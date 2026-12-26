package oauth.uma

import oauth.*

/** Sends the user to the server, which asks them for what it needs (UMA 2.0 Grant section 3.3.2): the query of the
  * claims interaction endpoint, or of the `redirectUser` of an [[oauth.ErrorResponse]].
  *
  * @param claimsRedirectUri
  *   where the answer goes. May be missing only if the client registered exactly one
  * @param state
  *   comes back in the answer
  */
final case class ClaimsInteractionRequest(
    clientId: ClientId,
    ticket: PermissionTicket,
    claimsRedirectUri: Option[RedirectUri] = None,
    state: Option[State] = None
) derives CanEqual

object ClaimsInteractionRequest {
  given FormCodec[ClaimsInteractionRequest] = FormCodec.derived
}
