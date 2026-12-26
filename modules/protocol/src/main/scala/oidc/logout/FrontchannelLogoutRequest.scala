package oidc.logout

import oauth.*

// OpenID Connect Front-Channel Logout 1.0.

/** The server tells a client through the browser that the user has logged out (section 2): the query that it adds to
  * the `frontchannel_logout_uri`. If one of the two is there, the other must be as well.
  */
final case class FrontchannelLogoutRequest(session: Option[LoggedOutSession] = None) derives CanEqual

object FrontchannelLogoutRequest {
  given FormCodec[FrontchannelLogoutRequest] = FormCodec.derived
}
