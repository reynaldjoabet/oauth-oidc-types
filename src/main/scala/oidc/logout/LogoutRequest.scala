package oidc.logout

import oauth.*
import oidc.IdToken

// OpenID Connect RP-Initiated Logout 1.0.

/** A client asks the server to log the user out (section 2), with a redirect to the `end_session_endpoint`.
  *
  * @param idTokenHint
  *   an earlier ID token, which says who should be logged out. Recommended
  * @param logoutHint
  *   the same in the form of a login hint
  * @param clientId
  *   needed when there is no ID token. With both, the server checks that they belong together
  * @param postLogoutRedirectUri
  *   where the user goes afterwards. The server only redirects to one that the client registered
  * @param state
  *   comes back in the [[LogoutResponse]]
  */
final case class LogoutRequest(
    idTokenHint: Option[IdToken] = None,
    logoutHint: Option[LogoutHint] = None,
    clientId: Option[ClientId] = None,
    postLogoutRedirectUri: Option[RedirectUri] = None,
    state: Option[State] = None,
    uiLocales: Option[NonEmptyList[LanguageTag]] = None
) derives CanEqual

object LogoutRequest {
  given FormCodec[LogoutRequest] = FormCodec.derived
}
