package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.jose.*
import oidc.assurance.*
import oidc.ciba.*

/** The members that OpenID Connect adds to the metadata of an authorization server.
  *
  * @param idTokenSigningAlgValuesSupported
  *   must contain `RS256`
  * @param claimTypesSupported
  *   when it is missing: `normal`
  * @param claimsSupported
  *   may leave some out
  * @param claimsParameterSupported
  *   whether a [[ClaimsRequest]] can be sent. When it is missing: false
  * @param requestParameterSupported
  *   when it is missing: false
  * @param requestUriParameterSupported
  *   when it is missing: true
  * @param requireRequestUriRegistration
  *   whether each `request_uri` must be registered first. When it is missing: false
  * @param nativeSsoSupported
  *   whether apps of one vendor can share a sign-in with a device secret. When it is missing: false
  * @param trustFrameworksSupported
  *   required, with the next one, if the server has [[oidc.assurance.VerifiedClaims]]
  * @param documentsSupported
  *   the types of documents that the server uses as evidence, such as `idcard`
  * @param digestAlgorithmsSupported
  *   for the digests of external attachments
  */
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
    claimTypesSupported: Option[List[ClaimType]] = None,
    claimsSupported: Option[List[ClaimName]] = None,
    claimsLocalesSupported: Option[List[LanguageTag]] = None,
    claimsParameterSupported: Option[Boolean] = None,
    requestParameterSupported: Option[Boolean] = None,
    requestUriParameterSupported: Option[Boolean] = None,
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
    promptValuesSupported: Option[List[Prompt]] = None,
    // Native SSO for Mobile Apps section 5, a draft
    nativeSsoSupported: Option[Boolean] = None,
    // Identity Assurance section 8
    trustFrameworksSupported: Option[List[TrustFramework]] = None,
    claimsInVerifiedClaimsSupported: Option[List[ClaimName]] = None,
    evidenceSupported: Option[List[EvidenceType]] = None,
    documentsSupported: Option[List[AssuranceIdentifier]] = None,
    documentsCheckMethodsSupported: Option[List[AssuranceIdentifier]] = None,
    electronicRecordsSupported: Option[List[AssuranceIdentifier]] = None,
    // Attachments section 8
    attachmentsSupported: Option[NonEmptyList[AttachmentType]] = None,
    digestAlgorithmsSupported: Option[List[AssuranceIdentifier]] = None
) derives CanEqual

object OpenIdMetadata {
  given JsonValueCodec[OpenIdMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
