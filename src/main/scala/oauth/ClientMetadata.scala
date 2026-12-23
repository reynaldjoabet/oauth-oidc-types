package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given

/** What a client says about itself when it is registered (RFC 7591 section 2), with the members other OAuth
  * specifications add. Those of OpenID Connect are in `oidc.OpenIdClientMetadata`.
  */
final case class ClientMetadata(
    // RFC 7591 section 2
    redirectUris: Option[List[RedirectUri]] = None,
    // When it is missing: client_secret_basic
    tokenEndpointAuthMethod: Option[ClientAuthenticationMethod] = None,
    // When it is missing: authorization_code
    grantTypes: Option[List[GrantType]] = None,
    // When it is missing: code
    responseTypes: Option[List[ResponseType]] = None,
    clientName: Option[DisplayText] = None,
    clientUri: Option[WebUrl] = None,
    logoUri: Option[WebUrl] = None,
    scope: Option[Scope] = None,
    contacts: Option[List[Contact]] = None,
    tosUri: Option[WebUrl] = None,
    policyUri: Option[WebUrl] = None,
    // Not both of these two
    jwksUri: Option[HttpsUrl] = None,
    jwks: Option[JsonObject] = None,
    softwareId: Option[SoftwareId] = None,
    softwareVersion: Option[SoftwareVersion] = None,
    softwareStatement: Option[SignedJwt] = None,
    // RFC 8705 sections 2.1.2 and 3.4; at most one of the five
    tlsClientAuthSubjectDn: Option[String] = None,
    tlsClientAuthSanDns: Option[String] = None,
    tlsClientAuthSanUri: Option[String] = None,
    tlsClientAuthSanIp: Option[String] = None,
    tlsClientAuthSanEmail: Option[String] = None,
    tlsClientCertificateBoundAccessTokens: Option[Boolean] = None,
    // RFC 9101 section 10.5
    requireSignedRequestObject: Option[Boolean] = None,
    // RFC 9126 section 6
    requirePushedAuthorizationRequests: Option[Boolean] = None,
    // RFC 9396 section 10
    authorizationDetailsTypes: Option[List[AuthorizationDetailType]] = None,
    // RFC 9449 section 5.2
    dpopBoundAccessTokens: Option[Boolean] = None,
    // RFC 9701 section 6
    introspectionSignedResponseAlg: Option[JwsAlgorithm] = None,
    introspectionEncryptedResponseAlg: Option[JweAlgorithm] = None,
    introspectionEncryptedResponseEnc: Option[JweEncryption] = None,
    // JWT Secured Authorization Response Mode (JARM) section 3
    authorizationSignedResponseAlg: Option[JwsAlgorithm] = None,
    authorizationEncryptedResponseAlg: Option[JweAlgorithm] = None,
    authorizationEncryptedResponseEnc: Option[JweEncryption] = None,
    // FAPI 2.0 Security Profile section 5.2.2.1.1
    useMtlsEndpointAliases: Option[Boolean] = None,
    // OpenID Federation sections 5.1.2 and 5.2
    clientRegistrationTypes: Option[List[ClientRegistrationType]] = None,
    signedJwksUri: Option[HttpsUrl] = None,
    organizationName: Option[DisplayText] = None,
    description: Option[DisplayText] = None,
    keywords: Option[List[DisplayText]] = None,
    informationUri: Option[WebUrl] = None,
    organizationUri: Option[WebUrl] = None,
    // User-Managed Access (UMA) 2.0 Grant section 2
    claimsRedirectUris: Option[List[RedirectUri]] = None,
    // OpenID for Verifiable Presentations section 5.1
    encryptedResponseEncValuesSupported: Option[List[JweEncryption]] = None,
    vpFormatsSupported: Option[JsonObject] = None,
    // OpenID for Verifiable Credential Issuance section 12.1
    credentialOfferEndpoint: Option[ResourceUri] = None
) derives CanEqual

object ClientMetadata {
  given JsonValueCodec[ClientMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
