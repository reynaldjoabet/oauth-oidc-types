package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** What a wallet sends to the credential endpoint (section 8.2).
  *
  * @param credential
  *   in JSON, either `credential_identifier` or `credential_configuration_id`
  * @param proofs
  *   the keys for the credentials. Required if the configuration has `proof_types_supported`
  * @param credentialResponseEncryption
  *   when it is missing, the answer is not encrypted
  */
final case class CredentialRequest(
    credential: RequestedCredential,
    proofs: Option[KeyProofs] = None,
    credentialResponseEncryption: Option[CredentialResponseEncryption] = None
) derives CanEqual

object CredentialRequest {
  private final case class Members(
      credentialIdentifier: Option[CredentialIdentifier] = None,
      credentialConfigurationId: Option[CredentialConfigurationId] = None,
      proofs: Option[KeyProofs] = None,
      credentialResponseEncryption: Option[CredentialResponseEncryption] = None
  )
  private given JsonValueCodec[Members] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[CredentialRequest] = JsonCodecs.checked[Members, CredentialRequest] { found =>
    val credential = (found.credentialIdentifier, found.credentialConfigurationId) match {
      case (Some(id), None) => Right(RequestedCredential.Identifier(id))
      case (None, Some(id)) => Right(RequestedCredential.Configuration(id))
      case _                => Left("Should have either credential_identifier or credential_configuration_id")
    }
    credential.map(CredentialRequest(_, found.proofs, found.credentialResponseEncryption))
  } { request =>
    val commonMembers =
      Members(proofs = request.proofs, credentialResponseEncryption = request.credentialResponseEncryption)
    request.credential match {
      case RequestedCredential.Identifier(id)    => commonMembers.copy(credentialIdentifier = Some(id))
      case RequestedCredential.Configuration(id) => commonMembers.copy(credentialConfigurationId = Some(id))
    }
  }
}
