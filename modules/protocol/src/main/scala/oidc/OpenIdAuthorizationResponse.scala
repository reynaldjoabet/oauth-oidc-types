package oidc

import oauth.*
import oidc.logout.SessionState

// OpenID Connect Core 1.0.

/** An authorization response with what OpenID Connect adds (sections 3.1.2.5, 3.2.2.5 and 3.3.2.5).
  *
  * @param idToken
  *   if the response type has [[oauth.ResponseName.IdToken]]
  * @param sessionState
  *   if the server supports session management (Session Management section 2)
  */
final case class OpenIdAuthorizationResponse(
    oauthResponse: AuthorizationResponse,
    idToken: Option[IdToken] = None,
    sessionState: Option[SessionState] = None
) derives CanEqual

object OpenIdAuthorizationResponse {
  given FormCodec[OpenIdAuthorizationResponse] = FormCodec.derived
}
