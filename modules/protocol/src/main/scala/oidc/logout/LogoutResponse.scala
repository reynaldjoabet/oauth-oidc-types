package oidc.logout

import oauth.*

// OpenID Connect RP-Initiated Logout 1.0.

/** The user is back at the `post_logout_redirect_uri` (section 3), with the `state` of the [[LogoutRequest]]. */
final case class LogoutResponse(state: Option[State] = None) derives CanEqual

object LogoutResponse {
  given FormCodec[LogoutResponse] = FormCodec.derived
}
