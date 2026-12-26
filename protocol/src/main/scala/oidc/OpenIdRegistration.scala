package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.jose.*
import oidc.assurance.AssuranceIdentifier
import oidc.ciba.*
import oauth.jar.*

/** The members that OpenID Connect adds to the registration of a client.
  *
  * @param applicationType
  *   when it is missing: `web`
  * @param sectorIdentifierUri
  *   a file that lists redirect URIs. Clients that share it get the same pairwise `sub` for a user
  * @param idTokenSignedResponseAlg
  *   when it is missing: `RS256`
  * @param idTokenEncryptedResponseAlg
  *   when it is missing, ID tokens are not encrypted
  * @param idTokenEncryptedResponseEnc
  *   when it is missing: `A128CBC-HS256`. Only together with the one before
  * @param userinfoSignedResponseAlg
  *   when it is missing, the UserInfo response is JSON and not a JWT
  * @param requestObjectSigningAlg
  *   the server refuses request objects that are signed in another way
  * @param tokenEndpointAuthSigningAlg
  *   the server refuses client assertions that are signed in another way. Never `none`
  * @param defaultMaxAge
  *   for requests without a `max_age`
  * @param requireAuthTime
  *   whether ID tokens must have an `auth_time`. When it is missing: false
  * @param defaultAcrValues
  *   for requests that do not ask for one, the preferred one first
  * @param digestAlgorithm
  *   for the digests of external attachments. When it is missing: `sha-256`
  */
final case class OpenIdRegistration(
    // OpenID Connect Dynamic Client Registration section 2
    applicationType: Option[ApplicationType] = None,
    sectorIdentifierUri: Option[HttpsUrl] = None,
    subjectType: Option[SubjectType] = None,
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
    backchannelTokenDeliveryMode: Option[DeliveryMode] = None,
    backchannelClientNotificationEndpoint: Option[HttpsUrl] = None,
    backchannelAuthenticationRequestSigningAlg: Option[JwsAlgorithm] = None,
    backchannelUserCodeParameter: Option[Boolean] = None,
    // Relying Party Metadata Choices section 2: all that the client supports, from which the server chooses
    subjectTypesSupported: Option[List[SubjectType]] = None,
    idTokenSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    idTokenEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    idTokenEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    userinfoSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    userinfoEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    userinfoEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    requestObjectSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    requestObjectEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    requestObjectEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    tokenEndpointAuthMethodsSupported: Option[List[ClientAuthenticationMethod]] = None,
    tokenEndpointAuthSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    backchannelAuthenticationRequestSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    authorizationSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    authorizationEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    authorizationEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    introspectionSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    introspectionEncryptionAlgValuesSupported: Option[List[JweAlgorithm]] = None,
    introspectionEncryptionEncValuesSupported: Option[List[JweEncryption]] = None,
    // Attachments section 7
    digestAlgorithm: Option[AssuranceIdentifier] = None
) derives CanEqual

object OpenIdRegistration {
  given JsonValueCodec[OpenIdRegistration] = JsonCodecMaker.make(JsonCodecs.config)
}
