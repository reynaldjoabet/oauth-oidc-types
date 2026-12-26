package oidc.issuance

import oauth.*

// OpenID for Verifiable Credential Issuance 1.0.

/** Exchanges the code of an offer for an access token (section 6.1). The answer is an [[oauth.TokenResponse]] or an
  * [[oauth.ErrorResponse]]. [[oauth.TokenRequest]] reads it as `Other`.
  *
  * @param txCode
  *   required if the offer had a [[TransactionCode]]
  */
final case class PreAuthorizedCodeTokenRequest(
    preAuthorizedCode: PreAuthorizedCode,
    txCode: Option[TransactionCodeValue] = None,
    scope: Option[Scope] = None,
    resource: List[ResourceUri] = Nil,
    authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None
) derives CanEqual

object PreAuthorizedCodeTokenRequest {
  given FormCodec[PreAuthorizedCodeTokenRequest] =
    TokenRequest.grant(
      GrantType.PreAuthorizedCode,
      FormCodec.derivedWith("preAuthorizedCode" -> ParameterName.PreAuthorizedCode)
    )
}
