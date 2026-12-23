package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** An entry of `authorization_details` that asks for a credential (section 5.1.1), or that the token response has
  * (section 6.2). `detail.as[CredentialDetail]` reads one whose type is [[CredentialDetail.Type]].
  *
  * @param claims
  *   the claims that the credential should have
  * @param credentialIdentifiers
  *   only in the token response, where it is required: what to ask the credential endpoint for
  */
final case class CredentialDetail(
    credentialConfigurationId: CredentialConfigurationId,
    claims: Option[NonEmptyList[ClaimDescription]] = None,
    credentialIdentifiers: Option[NonEmptyList[CredentialIdentifier]] = None
) derives CanEqual {

  /** The same as an entry of `authorization_details`. */
  def toAuthorizationDetail: AuthorizationDetail = AuthorizationDetail.of(CredentialDetail.Type, this)
}

object CredentialDetail {
  val Type: AuthorizationDetailType = AuthorizationDetailType("openid_credential")

  given JsonValueCodec[CredentialDetail] = JsonCodecMaker.make(JsonCodecs.config)
}
