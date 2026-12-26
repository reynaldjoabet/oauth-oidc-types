package oidc.logout

import oauth.*

// OpenID Connect Front-Channel Logout 1.0.

/** Which session has ended (section 2): the `iss` and `sid` of its ID token. */
final case class LoggedOutSession(iss: Issuer, sid: SessionId) derives CanEqual

object LoggedOutSession {
  given FormCodec[LoggedOutSession] = FormCodec.derived
}
