package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The members that OpenID Connect adds to the registration of a client. */
final case class OpenIdRegistration(
    // OpenID Connect Dynamic Client Registration section 2
    applicationType: Option[ApplicationType] = None,
    sectorIdentifierUri: Option[HttpsUrl] = None,
    subjectType: Option[SubjectType] = None,
    // When it is missing: RS256
    idTokenSignedResponseAlg: Option[JwsAlgorithm] = None,
    idTokenEncryptedResponseAlg: Option[JweAlgorithm] = None,
    idTokenEncryptedResponseEnc: Option[JweEncryption] = None,
    userinfoSignedResponseAlg: Option[JwsAlgorithm] = None,
    userinfoEncryptedResponseAlg: Option[JweAlgorithm] = None,
    userinfoEncryptedResponseEnc: Option[JweEncryption] = None,
    requestObjectSigningAlg: Option[JwsAlgorithm] = None,
    requestObjectEncryptionAlg: Option[JweAlgorithm] = None,
    requestObjectEncryptionEnc: Option[JweEncryption] = None,
    tokenEndpointAuthSigningAlg: Option[JwsAlgorithm] = None,
    defaultMaxAge: Option[Seconds] = None,
    requireAuthTime: Option[Boolean] = None,
    defaultAcrValues: Option[List[Acr]] = None,
    initiateLoginUri: Option[HttpsUrl] = None,
    requestUris: Option[List[RequestUri]] = None,
    // RP-Initiated Logout section 3.1
    postLogoutRedirectUris: Option[List[RedirectUri]] = None,
    // Front-Channel Logout section 2
    frontchannelLogoutUri: Option[WebUrl] = None,
    frontchannelLogoutSessionRequired: Option[Boolean] = None,
    // Back-Channel Logout section 2.2
    backchannelLogoutUri: Option[WebUrl] = None,
    backchannelLogoutSessionRequired: Option[Boolean] = None,
    // Client-Initiated Backchannel Authentication Flow section 4
    backchannelTokenDeliveryMode: Option[TokenDeliveryMode] = None,
    backchannelClientNotificationEndpoint: Option[HttpsUrl] = None,
    backchannelAuthenticationRequestSigningAlg: Option[JwsAlgorithm] = None,
    backchannelUserCodeParameter: Option[Boolean] = None
) derives CanEqual

object OpenIdRegistration {
  given JsonValueCodec[OpenIdRegistration] = JsonCodecMaker.make(JsonCodecs.config)
}

/** What an OpenID Connect client says about itself when it is registered: one JSON object with both. */
final case class OpenIdClientMetadata(client: ClientMetadata, openId: OpenIdRegistration) derives CanEqual

object OpenIdClientMetadata {
  given JsonValueCodec[OpenIdClientMetadata] =
    JsonCodecs.merged(OpenIdClientMetadata.apply)(metadata => (metadata.client, metadata.openId))
}
