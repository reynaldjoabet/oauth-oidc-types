package oidc

import oauth.*

// OpenID Connect Core 1.0.

/** An authentication request (section 3.1.2.1): an OAuth authorization request whose scope has
  * [[StandardScope.OpenId]], and the parameters that OpenID Connect adds. It can be pushed as well (RFC 9126).
  * `max_age` and `acr_values` are in the OAuth request, because RFC 9470 uses them there.
  *
  * @param nonce
  *   comes back in the ID token. Required if the authorization endpoint returns the ID token (section 3.2.2.1)
  * @param prompt
  *   which pages to show. [[Prompt.NoInteraction]] together with another value is an error
  * @param uiLocales
  *   the languages of the user for the pages, the preferred one first
  * @param claimsLocales
  *   the same for the claims (section 5.2)
  * @param idTokenHint
  *   an ID token of the user who should be signed in
  * @param claims
  *   single claims to return (section 5.5)
  * @param registration
  *   what a self-issued provider needs to know about the client (section 7.2.1)
  */
final case class OpenIdAuthenticationRequest(
    oauthRequest: AuthorizationRequest,
    nonce: Option[Nonce] = None,
    display: Option[Display] = None,
    prompt: Option[NonEmptyList[Prompt]] = None,
    uiLocales: Option[NonEmptyList[LanguageTag]] = None,
    claimsLocales: Option[NonEmptyList[LanguageTag]] = None,
    idTokenHint: Option[IdToken] = None,
    loginHint: Option[LoginHint] = None,
    claims: Option[ClaimsRequest] = None,
    registration: Option[OpenIdClientMetadata] = None
) derives CanEqual

object OpenIdAuthenticationRequest {
  private given FormValue[ClaimsRequest]        = FormValue.json
  private given FormValue[OpenIdClientMetadata] = FormValue.json

  given FormCodec[OpenIdAuthenticationRequest] = FormCodec.derived
}
