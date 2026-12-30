package oauth

import oauth.grants.{GrantId, GrantManagementAction}
import oauth.jose.JwkThumbprint
import oauth.pkce.{CodeChallenge, CodeChallengeMethod}

/** Asks the user for access (RFC 6749 sections 4.1.1 and 4.2.1): the query of the authorization endpoint, or the body
  * of a pushed authorization request (RFC 9126 section 2.1). With OpenID Connect, see
  * `oidc.OpenIdAuthenticationRequest`.
  *
  * A request with a `request` or `request_uri` is refused, because its other parameters must not be used (RFC 9101
  * section 5): read an [[oauth.jar.IndirectAuthorizationRequest]] instead.
  *
  * @param redirectUri
  *   where the answer goes. The server must compare it with those that the client registered, before it redirects to it
  * @param state
  *   comes back in the answer, so that the client can see that it belongs to this request
  * @param responseMode
  *   when it is missing: [[ResponseType.defaultMode]]
  * @param codeChallengeMethod
  *   when it is missing: `plain`
  * @param resource
  *   the APIs that the access token is for
  * @param dpopJkt
  *   the DPoP key that the code will be bound to
  * @param acrValues
  *   how the user should sign in, the preferred one first
  * @param maxAge
  *   the user has to sign in again if the last time is longer ago than this
  * @param grantId
  *   the grant that is changed. Required with `merge` and `replace`
  */
final case class AuthorizationRequest(
    clientId: ClientId,
    responseType: ResponseType,
    redirectUri: Option[RedirectUri] = None,
    scope: Option[Scope] = None,
    state: Option[State] = None,
    // OAuth 2.0 Multiple Response Type Encoding Practices section 2.1
    responseMode: Option[ResponseMode] = None,
    // RFC 7636 section 4.3
    codeChallenge: Option[CodeChallenge] = None,
    codeChallengeMethod: Option[CodeChallengeMethod] = None,
    // RFC 8707 section 2.1
    resource: List[ResourceUri] = Nil,
    // RFC 9396 section 2
    authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None,
    // RFC 9449 section 10
    dpopJkt: Option[JwkThumbprint] = None,
    // RFC 9470 section 4, from OpenID Connect
    acrValues: Option[NonEmptyList[Acr]] = None,
    maxAge: Option[Seconds] = None,
    // Grant Management for OAuth 2.0 section 5.2, a draft
    grantId: Option[GrantId] = None,
    grantManagementAction: Option[GrantManagementAction] = None
) derives CanEqual

object AuthorizationRequest {
  given FormCodec[AuthorizationRequest] = FormCodec.derived[AuthorizationRequest].checked { parameters =>
    val hasRequestOrUri = parameters.contains(ParameterName.Request) || parameters.contains(ParameterName.RequestUri)
    Either.cond(
      !hasRequestOrUri,
      (),
      "Should be read as an IndirectAuthorizationRequest: it has a request or request_uri"
    )
  }
}
