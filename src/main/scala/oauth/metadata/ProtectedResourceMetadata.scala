package oauth.metadata

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given
import oauth.attestation.AttestationProofMethod
import oauth.jose.*
import oauth.registration.*

// RFC 9728, OAuth 2.0 Protected Resource Metadata.

/** What an API says about itself at `/.well-known/oauth-protected-resource` (section 2). The client must check that
  * `resource` is the one it asked for (section 3.3).
  *
  * @param resource
  *   must be the one that the client asked for
  * @param jwksUri
  *   the public keys of the API, for example for responses that it signs
  * @param bearerMethodsSupported
  *   an empty list means that no bearer token is accepted. When it is missing, nothing is known
  * @param resourceSigningAlgValuesSupported
  *   for responses that the API signs
  * @param dpopBoundAccessTokensRequired
  *   when it is missing: false
  */
final case class ProtectedResourceMetadata(
    resource: ResourceUri,
    authorizationServers: Option[List[Issuer]] = None,
    jwksUri: Option[HttpsUrl] = None,
    scopesSupported: Option[List[ScopeToken]] = None,
    bearerMethodsSupported: Option[List[BearerMethod]] = None,
    resourceSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    resourceName: Option[DisplayText] = None,
    resourceDocumentation: Option[WebUrl] = None,
    resourcePolicyUri: Option[WebUrl] = None,
    resourceTosUri: Option[WebUrl] = None,
    tlsClientCertificateBoundAccessTokens: Option[Boolean] = None,
    authorizationDetailsTypesSupported: Option[List[AuthorizationDetailType]] = None,
    dpopSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    dpopBoundAccessTokensRequired: Option[Boolean] = None,
    signedMetadata: Option[SignedJwt] = None,
    // OpenID Federation section 5.2
    jwks: Option[JsonObject] = None,
    signedJwksUri: Option[HttpsUrl] = None,
    organizationName: Option[DisplayText] = None,
    description: Option[DisplayText] = None,
    keywords: Option[List[DisplayText]] = None,
    contacts: Option[List[Contact]] = None,
    logoUri: Option[WebUrl] = None,
    organizationUri: Option[WebUrl] = None,
    // Attestation-Based Client Authentication sections 6.3 and 8, a draft
    challengeEndpoint: Option[HttpsUrl] = None,
    clientAttestationSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    clientAttestationPopSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    clientAttestationPopMethodsSupported: Option[NonEmptyList[AttestationProofMethod]] = None
) derives CanEqual

object ProtectedResourceMetadata {
  given JsonValueCodec[ProtectedResourceMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
