package oidc.ciba

import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** Asks the token endpoint for the tokens (section 10.1), with [[DeliveryMode.Poll]] or [[DeliveryMode.Ping]]. The
  * answer is an [[oidc.OpenIdTokenResponse]] or an [[oauth.ErrorResponse]]. [[oauth.TokenRequest]] reads it as `Other`.
  */
final case class CibaTokenRequest(authReqId: AuthenticationRequestId) derives CanEqual

object CibaTokenRequest {
  given FormCodec[CibaTokenRequest] = TokenRequest.grant(GrantType.Ciba, FormCodec.derived)
}
