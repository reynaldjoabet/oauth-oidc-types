package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The members that OpenID Connect adds to the metadata of an authorization server. */
final case class OpenIdMetadata(
    // OpenID Connect Discovery section 3
    subjectTypesSupported: List[SubjectType],
    idTokenSigningAlgValuesSupported: List[JwsAlgorithm],
    userinfoEndpoint: Option[HttpsUrl] = None,
    acrValuesSupported: Option[List[Acr]] = None,
    idTokenEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    idTokenEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    userinfoSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    userinfoEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    userinfoEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    requestObjectSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    requestObjectEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    requestObjectEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    displayValuesSupported: Option[List[Display]] = None,
    // When it is missing: normal
    claimTypesSupported: Option[List[ClaimType]] = None,
    claimsSupported: Option[List[ClaimName]] = None,
    claimsLocalesSupported: Option[List[LanguageTag]] = None,
    // When they are missing: false
    claimsParameterSupported: Option[Boolean] = None,
    requestParameterSupported: Option[Boolean] = None,
    // When it is missing: true
    requestUriParameterSupported: Option[Boolean] = None,
    // When it is missing: false
    requireRequestUriRegistration: Option[Boolean] = None,
    // Session Management section 3.3
    checkSessionIframe: Option[HttpsUrl] = None,
    // RP-Initiated Logout section 2.1
    endSessionEndpoint: Option[HttpsUrl] = None,
    // Front-Channel Logout section 3
    frontchannelLogoutSupported: Option[Boolean] = None,
    frontchannelLogoutSessionSupported: Option[Boolean] = None,
    // Back-Channel Logout section 2.1
    backchannelLogoutSupported: Option[Boolean] = None,
    backchannelLogoutSessionSupported: Option[Boolean] = None,
    // Client-Initiated Backchannel Authentication Flow section 4
    backchannelTokenDeliveryModesSupported: Option[List[TokenDeliveryMode]] = None,
    backchannelAuthenticationEndpoint: Option[HttpsUrl] = None,
    backchannelAuthenticationRequestSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    backchannelUserCodeParameterSupported: Option[Boolean] = None,
    // Initiating User Registration section 4.1
    promptValuesSupported: Option[List[Prompt]] = None
) derives CanEqual

object OpenIdMetadata {
  given JsonValueCodec[OpenIdMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}

/** What an OpenID provider says about itself at `/.well-known/openid-configuration` (OpenID Connect Discovery section
  * 3): one JSON object with both.
  */
final case class OpenIdProviderMetadata(server: AuthorizationServerMetadata, openId: OpenIdMetadata) derives CanEqual

object OpenIdProviderMetadata {
  given JsonValueCodec[OpenIdProviderMetadata] =
    JsonCodecs.merged(OpenIdProviderMetadata.apply)(metadata => (metadata.server, metadata.openId))
}
