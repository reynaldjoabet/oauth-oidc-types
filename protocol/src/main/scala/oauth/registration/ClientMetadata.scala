package oauth.registration

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.attestation.AttestationProofMethod
import oauth.jose.*

/** What a client says about itself when it is registered (RFC 7591 section 2), with the members other OAuth
  * specifications add. Those of OpenID Connect are in `oidc.OpenIdClientMetadata`.
  *
  * @param tokenEndpointAuthMethod
  *   when it is missing: `client_secret_basic`
  * @param grantTypes
  *   when it is missing: `authorization_code`. [[oauth.ResponseType.requiredGrantTypes]] says which ones a response
  *   type needs
  * @param responseTypes
  *   when it is missing: `code`
  * @param clientName
  *   shown to the user, who otherwise may see the client id
  * @param clientUri
  *   a page about the client
  * @param scope
  *   what the client can ask for
  * @param tosUri
  *   the terms of service, for the user
  * @param policyUri
  *   how the client uses personal data, for the user
  * @param jwksUri
  *   the public keys of the client. Preferred to `jwks`, because keys can then be replaced. Not both
  * @param jwks
  *   the public keys themselves, for a client that cannot publish them at a URL
  * @param softwareId
  *   the same for every installation of the client, unlike the client id
  * @param softwareVersion
  *   changes with every update of the software
  * @param softwareStatement
  *   signed metadata. If the server trusts it, it counts more than the other members
  * @param tlsClientAuthSubjectDn
  *   the subject of the certificate, for `tls_client_auth`. At most one of the five `tls_client_auth` members is there
  * @param tlsClientAuthSanIp
  *   compared as an address and not as text
  * @param requirePushedAuthorizationRequests
  *   when it is missing: false
  * @param dpopBoundAccessTokens
  *   whether the client always uses DPoP. When it is missing: false
  * @param authorizationSignedResponseAlg
  *   when it is missing: `RS256`. Never `none`
  * @param authorizationEncryptedResponseAlg
  *   when it is missing, authorization responses are not encrypted
  * @param authorizationEncryptedResponseEnc
  *   when it is missing: `A128CBC-HS256`. Only together with the one before
  * @param useMtlsEndpointAliases
  *   when it is missing: false
  * @param responseModes
  *   when it is missing, the client may use all that the server supports
  * @param spiffeId
  *   the SPIFFE ID that the client proves to have, or the start of it. Required with the `spiffe_` methods in a
  *   [[ClientIdMetadataDocument]]
  * @param spiffeBundleEndpoint
  *   the public keys of the client's trust domain. When it is missing, the server must know them in another way
  */
final case class ClientMetadata(
    // RFC 7591 section 2
    redirectUris: Option[List[RedirectUri]] = None,
    tokenEndpointAuthMethod: Option[ClientAuthenticationMethod] = None,
    grantTypes: Option[List[GrantType]] = None,
    responseTypes: Option[List[ResponseType]] = None,
    clientName: Option[DisplayText] = None,
    clientUri: Option[WebUrl] = None,
    logoUri: Option[WebUrl] = None,
    scope: Option[Scope] = None,
    contacts: Option[List[Contact]] = None,
    tosUri: Option[WebUrl] = None,
    policyUri: Option[WebUrl] = None,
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
    // FAPI 2.0 Message Signing section 5.3.3
    responseModes: Option[List[ResponseMode]] = None,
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
    credentialOfferEndpoint: Option[ResourceUri] = None,
    // Attestation-Based Client Authentication section 9, a draft
    clientAttestationSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    clientAttestationPopSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    clientAttestationPopMethodsSupported: Option[List[AttestationProofMethod]] = None,
    // SPIFFE Client Authentication section 5.1, a draft
    spiffeId: Option[SpiffeIdPattern] = None,
    spiffeBundleEndpoint: Option[HttpsUrl] = None
) derives CanEqual

object ClientMetadata {
  given JsonValueCodec[ClientMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
