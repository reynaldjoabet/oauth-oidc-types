package oidc.logout

import oauth.*

// OpenID Connect Back-Channel Logout 1.0.

/** The server tells a client directly that a user has logged out (section 2.5). The client answers with status 200, or
  * 400 with an [[oauth.ErrorResponse]].
  */
final case class BackchannelLogoutRequest(logoutToken: LogoutToken) derives CanEqual

object BackchannelLogoutRequest {
  given FormCodec[BackchannelLogoutRequest] = FormCodec.derived
}
