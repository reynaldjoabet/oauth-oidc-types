package oidc

import oauth.*

// OpenID Connect Core 1.0.

/** Asks a client to sign the user in (section 4), sent to its `initiate_login_uri`. Anybody can send one.
  *
  * @param iss
  *   the server that the client should use
  * @param targetLinkUri
  *   where the client should send the user afterwards. It must check it, or it sends users to any site
  */
final case class LoginInitiationRequest(
    iss: Issuer,
    loginHint: Option[LoginHint] = None,
    targetLinkUri: Option[WebUrl] = None
) derives CanEqual

object LoginInitiationRequest {
  given FormCodec[LoginInitiationRequest] = FormCodec.derived
}
