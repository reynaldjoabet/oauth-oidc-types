package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import java.nio.charset.StandardCharsets.UTF_8
import oauth.*

/** The `proofs` of a [[CredentialRequest]] (section 8.2 and appendix F). The issuer makes a credential for each key. In
  * JSON, an object with one member, whose name is the [[ProofType]].
  */
enum KeyProofs derives CanEqual {

  /** One for each key. */
  case Jwt(proofs: NonEmptyList[CredentialRequestProof])

  /** W3C Verifiable Presentations, one for each key. */
  case DiVp(presentations: NonEmptyList[JsonObject])

  /** One for all keys. */
  case Attestation(attestation: KeyAttestation)

  /** Proofs of a type that is not one of these. */
  case Other(proofType: ProofType, proofs: NonEmptyList[JsonValue])
}

object KeyProofs {
  private given JsonKeyCodec[ProofType]                   = JsonCodecs.key(ProofType.either)
  private given JsonValueCodec[Map[ProofType, JsonValue]] = JsonCodecMaker.make

  private def read[A: JsonValueCodec](proofs: JsonValue): Either[String, NonEmptyList[A]] = {
    given JsonValueCodec[NonEmptyList[A]] = JsonCodecs.nonEmptyList[A]
    JsonDocument.readNested[NonEmptyList[A]](proofs.json.getBytes(UTF_8))
  }

  private def write[A: JsonValueCodec](proofs: NonEmptyList[A]): JsonValue = {
    given JsonValueCodec[NonEmptyList[A]] = JsonCodecs.nonEmptyList[A]
    JsonValue.of(proofs)
  }

  given JsonValueCodec[KeyProofs] = JsonCodecs.checked[Map[ProofType, JsonValue], KeyProofs](_.toList match {
    case (ProofType.Jwt, proofs) :: Nil         => read[CredentialRequestProof](proofs).map(Jwt(_))
    case (ProofType.DiVp, proofs) :: Nil        => read[JsonObject](proofs).map(DiVp(_))
    case (ProofType.Attestation, proofs) :: Nil =>
      read[KeyAttestation](proofs).flatMap {
        case only :: Nil => Right(Attestation(only))
        case _           => Left("Should have exactly one key attestation")
      }
    case (proofType, proofs) :: Nil => read[JsonValue](proofs).map(Other(proofType, _))
    case _                          => Left("Should have proofs of exactly one type")
  }) {
    case Jwt(proofs)              => Map(ProofType.Jwt -> write(proofs))
    case DiVp(presentations)      => Map(ProofType.DiVp -> write(presentations))
    case Attestation(attestation) => Map(ProofType.Attestation -> write(NonEmptyList(attestation)))
    case Other(proofType, proofs) => Map(proofType -> write(proofs))
  }
}
