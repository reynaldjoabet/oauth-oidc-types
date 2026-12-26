package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*
import oauth.JsonCodecs.given

/** The `credential_metadata` (section 12.2.4): how to show a credential.
  *
  * @param claims
  *   in the order in which to show them
  */
final case class CredentialMetadata(
    display: Option[NonEmptyList[CredentialDisplay]] = None,
    claims: Option[NonEmptyList[ClaimsDescription]] = None
) derives CanEqual

object CredentialMetadata {
  given JsonValueCodec[CredentialMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
