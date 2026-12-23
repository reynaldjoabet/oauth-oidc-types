package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.nio.charset.StandardCharsets.UTF_8
import oauth.*
import oauth.JsonCodecs.given

/** One piece of `evidence` (section 5.4.4). */
enum Evidence derives CanEqual {

  /** A passport, an identity card or another document (section 5.4.4.2). */
  case Document(
      checkDetails: Option[NonEmptyList[CheckDetail]] = None,
      documentDetails: Option[DocumentDetails] = None,
      attachments: Option[List[Attachment]] = None,
      derivedClaims: Option[JsonObject] = None
  )

  /** An entry in a register or another database (section 5.4.4.3). */
  case ElectronicRecord(
      checkDetails: Option[List[CheckDetail]] = None,
      record: Option[RecordDetails] = None,
      attachments: Option[List[Attachment]] = None,
      derivedClaims: Option[JsonObject] = None
  )

  /** Someone confirmed it (section 5.4.4.4). */
  case Vouch(
      checkDetails: Option[List[CheckDetail]] = None,
      attestation: Option[VouchAttestation] = None,
      attachments: Option[List[Attachment]] = None,
      derivedClaims: Option[JsonObject] = None
  )

  /** The person signed with a certificate (section 5.4.4.5). `issuer` and `serialNumber` are those of the certificate.
    */
  case ElectronicSignature(
      signatureType: AssuranceIdentifier,
      issuer: String,
      serialNumber: String,
      createdAt: Option[EvidenceTime] = None,
      attachments: Option[List[Attachment]] = None,
      derivedClaims: Option[JsonObject] = None
  )

  /** Evidence of a type that is not one of these, with all of its members. */
  case Other(evidenceType: EvidenceType, content: JsonObject)
}

object Evidence {
  private final case class TypeOnly(@named("type") evidenceType: EvidenceType)
  private given JsonValueCodec[TypeOnly]            = JsonCodecMaker.make
  private given JsonValueCodec[Document]            = JsonCodecMaker.make(JsonCodecs.config)
  private given JsonValueCodec[ElectronicRecord]    = JsonCodecMaker.make(JsonCodecs.config)
  private given JsonValueCodec[Vouch]               = JsonCodecMaker.make(JsonCodecs.config)
  private given JsonValueCodec[ElectronicSignature] = JsonCodecMaker.make(JsonCodecs.config)

  private def withType[A: JsonValueCodec](evidenceType: EvidenceType, members: A): JsonObject = {
    given JsonValueCodec[(TypeOnly, A)] = JsonCodecs.merged[TypeOnly, A, (TypeOnly, A)]((_, _))(identity)
    JsonObject.of((TypeOnly(evidenceType), members))
  }

  private def read(content: JsonObject): Either[String, Evidence] = {
    val json = content.json.getBytes(UTF_8)
    JsonDocument.readNested[TypeOnly](json).map(_.evidenceType).flatMap {
      case EvidenceType.Document            => JsonDocument.readNested[Document](json)
      case EvidenceType.ElectronicRecord    => JsonDocument.readNested[ElectronicRecord](json)
      case EvidenceType.Vouch               => JsonDocument.readNested[Vouch](json)
      case EvidenceType.ElectronicSignature => JsonDocument.readNested[ElectronicSignature](json)
      case other                            => Right(Other(other, content))
    }
  }

  given JsonValueCodec[Evidence] = JsonCodecs.checked[JsonObject, Evidence](read) {
    case document: Document             => withType(EvidenceType.Document, document)
    case record: ElectronicRecord       => withType(EvidenceType.ElectronicRecord, record)
    case vouch: Vouch                   => withType(EvidenceType.Vouch, vouch)
    case signature: ElectronicSignature => withType(EvidenceType.ElectronicSignature, signature)
    case Other(_, content)              => content
  }
}
