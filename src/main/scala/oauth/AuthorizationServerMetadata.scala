package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given

/** What an authorization server says about itself at `/.well-known/oauth-authorization-server` (RFC 8414 section 2),
  * with the members other OAuth specifications add. Those of OpenID Connect are in `oidc.OpenIdProviderMetadata`.
  *
  * The client must check that `issuer` is the one it asked for (section 3.3).
  */
final case class AuthorizationServerMetadata(
    // RFC 8414 section 2
    issuer: Issuer,
    responseTypesSupported: List[ResponseType],
    authorizationEndpoint: Option[HttpsUrl] = None,
    tokenEndpoint: Option[HttpsUrl] = None,
    jwksUri: Option[HttpsUrl] = None,
    registrationEndpoint: Option[HttpsUrl] = None,
    scopesSupported: Option[List[ScopeToken]] = None,
    // When it is missing: query and fragment
    responseModesSupported: Option[List[ResponseMode]] = None,
    // When it is missing: authorization_code and implicit
    grantTypesSupported: Option[List[GrantType]] = None,
    // When it is missing: client_secret_basic
    tokenEndpointAuthMethodsSupported: Option[List[ClientAuthenticationMethod]] = None,
    tokenEndpointAuthSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    serviceDocumentation: Option[WebUrl] = None,
    uiLocalesSupported: Option[List[LanguageTag]] = None,
    opPolicyUri: Option[WebUrl] = None,
    opTosUri: Option[WebUrl] = None,
    revocationEndpoint: Option[HttpsUrl] = None,
    revocationEndpointAuthMethodsSupported: Option[List[ClientAuthenticationMethod]] = None,
    revocationEndpointAuthSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    introspectionEndpoint: Option[HttpsUrl] = None,
    introspectionEndpointAuthMethodsSupported: Option[List[ClientAuthenticationMethod]] = None,
    introspectionEndpointAuthSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    // When it is missing, the server does not support PKCE
    codeChallengeMethodsSupported: Option[List[CodeChallengeMethod]] = None,
    signedMetadata: Option[SignedJwt] = None,
    // RFC 8628 section 4
    deviceAuthorizationEndpoint: Option[HttpsUrl] = None,
    // RFC 8705 sections 3.3 and 5
    tlsClientCertificateBoundAccessTokens: Option[Boolean] = None,
    mtlsEndpointAliases: Option[Map[String, HttpsUrl]] = None,
    // RFC 9101 section 10.5
    requireSignedRequestObject: Option[Boolean] = None,
    // RFC 9126 section 5
    pushedAuthorizationRequestEndpoint: Option[HttpsUrl] = None,
    requirePushedAuthorizationRequests: Option[Boolean] = None,
    // RFC 9207 section 3
    authorizationResponseIssParameterSupported: Option[Boolean] = None,
    // RFC 9396 section 10
    authorizationDetailsTypesSupported: Option[List[AuthorizationDetailType]] = None,
    // RFC 9449 section 5.1
    dpopSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    // RFC 9701 section 7
    introspectionSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    introspectionEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    introspectionEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    // RFC 9728 section 4
    protectedResources: Option[List[ResourceUri]] = None,
    // RFC 10092 section 3
    identityChainingRequestedTokenTypesSupported: Option[List[TokenTypeId]] = None,
    // Token Status List, approved as an RFC
    statusListAggregationEndpoint: Option[HttpsUrl] = None,
    // OpenID Federation sections 5.1.3 and 5.2
    clientRegistrationTypesSupported: Option[List[ClientRegistrationType]] = None,
    federationRegistrationEndpoint: Option[HttpsUrl] = None,
    jwks: Option[JsonObject] = None,
    signedJwksUri: Option[HttpsUrl] = None,
    organizationName: Option[DisplayText] = None,
    displayName: Option[DisplayText] = None,
    description: Option[DisplayText] = None,
    keywords: Option[List[DisplayText]] = None,
    contacts: Option[List[Contact]] = None,
    logoUri: Option[WebUrl] = None,
    informationUri: Option[WebUrl] = None,
    organizationUri: Option[WebUrl] = None,
    // User-Managed Access (UMA) 2.0 Grant section 2 and Federated Authorization section 2
    claimsInteractionEndpoint: Option[HttpsUrl] = None,
    umaProfilesSupported: Option[List[ResourceUri]] = None,
    permissionEndpoint: Option[HttpsUrl] = None,
    resourceRegistrationEndpoint: Option[HttpsUrl] = None,
    // OpenID for Verifiable Credential Issuance section 12.3. When it is missing: false
    @named("pre-authorized_grant_anonymous_access_supported")
    preAuthorizedGrantAnonymousAccessSupported: Option[Boolean] = None
) derives CanEqual

object AuthorizationServerMetadata {
  given JsonValueCodec[AuthorizationServerMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
