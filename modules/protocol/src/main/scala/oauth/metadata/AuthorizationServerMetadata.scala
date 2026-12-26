package oauth.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given
import oauth.attestation.AttestationProofMethod
import oauth.grants.GrantManagementAction
import oauth.jose.*
import oauth.pkce.*
import oauth.registration.*

/** What an authorization server says about itself at `/.well-known/oauth-authorization-server` (RFC 8414 section 2),
  * with the members other OAuth specifications add. Those of OpenID Connect are in `oidc.OpenIdProviderMetadata`.
  *
  * The client must check that `issuer` is the one it asked for (section 3.3).
  *
  * @param issuer
  *   must be the one that the client asked for
  * @param authorizationEndpoint
  *   required if a grant type uses it
  * @param tokenEndpoint
  *   required unless `implicit` is the only grant type
  * @param jwksUri
  *   the public keys that the server signs with
  * @param scopesSupported
  *   the server may support others that it does not list
  * @param responseModesSupported
  *   when it is missing: `query` and `fragment`
  * @param grantTypesSupported
  *   when it is missing: `authorization_code` and `implicit`
  * @param tokenEndpointAuthMethodsSupported
  *   when it is missing: `client_secret_basic`
  * @param tokenEndpointAuthSigningAlgValuesSupported
  *   required with `private_key_jwt` or `client_secret_jwt`. Never `none`
  * @param opPolicyUri
  *   how clients may use the data of the server, for the person who registers one
  * @param opTosUri
  *   the terms of service, for the same person
  * @param revocationEndpointAuthMethodsSupported
  *   when it is missing: `client_secret_basic`
  * @param introspectionEndpointAuthMethodsSupported
  *   has no default. It can also name an access token type
  * @param codeChallengeMethodsSupported
  *   when it is missing, the server does not support PKCE
  * @param mtlsEndpointAliases
  *   other URLs of the endpoints, by their names here, for clients that use mutual TLS
  * @param requirePushedAuthorizationRequests
  *   when it is missing: false
  * @param authorizationResponseIssParameterSupported
  *   whether authorization responses have an `iss`. When it is missing: false
  * @param preAuthorizedGrantAnonymousAccessSupported
  *   when it is missing: false
  * @param grantManagementActionRequired
  *   whether every authorization request must have a `grant_management_action`. When it is missing: false
  * @param challengeEndpoint
  *   where a client gets a challenge for its next [[oauth.attestation.ClientAttestationProof]]
  * @param clientAttestationPopMethodsSupported
  *   when it is there without `none`, clients should send an attestation with every request
  * @param clientIdMetadataDocumentSupported
  *   whether a client id can be the URL of a [[oauth.registration.ClientIdMetadataDocument]]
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
    responseModesSupported: Option[List[ResponseMode]] = None,
    grantTypesSupported: Option[List[GrantType]] = None,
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
    preAuthorizedGrantAnonymousAccessSupported: Option[Boolean] = None,
    // Grant Management for OAuth 2.0 section 7.1, a draft
    grantManagementActionsSupported: Option[List[GrantManagementAction]] = None,
    grantManagementEndpoint: Option[HttpsUrl] = None,
    grantManagementActionRequired: Option[Boolean] = None,
    // Attestation-Based Client Authentication sections 6.3 and 8, a draft
    challengeEndpoint: Option[HttpsUrl] = None,
    clientAttestationSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    clientAttestationPopSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    clientAttestationPopMethodsSupported: Option[NonEmptyList[AttestationProofMethod]] = None,
    // Client ID Metadata Document section 8, a draft
    clientIdMetadataDocumentSupported: Option[Boolean] = None
) derives CanEqual

object AuthorizationServerMetadata {
  given JsonValueCodec[AuthorizationServerMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
