package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** What an issuer says about itself at `/.well-known/openid-credential-issuer` (section 12.2.4). The wallet must check
  * that `credentialIssuer` is the one it asked for.
  *
  * @param authorizationServers
  *   when it is missing, the issuer is its own authorization server
  * @param nonceEndpoint
  *   when it is there, key proofs need a [[CredentialNonce]]
  * @param credentialRequestEncryption
  *   when it is missing, requests are not encrypted
  * @param credentialResponseEncryption
  *   when it is missing, responses are not encrypted
  * @param batchCredentialIssuance
  *   when it is missing, a request may have only one key
  * @param display
  *   the name of the issuer, for each language
  */
final case class CredentialIssuerMetadata(
    credentialIssuer: Issuer,
    credentialEndpoint: HttpsUrl,
    credentialConfigurationsSupported: Map[CredentialConfigurationId, CredentialConfiguration],
    authorizationServers: Option[NonEmptyList[Issuer]] = None,
    nonceEndpoint: Option[HttpsUrl] = None,
    deferredCredentialEndpoint: Option[HttpsUrl] = None,
    notificationEndpoint: Option[HttpsUrl] = None,
    credentialRequestEncryption: Option[CredentialRequestEncryptionMetadata] = None,
    credentialResponseEncryption: Option[CredentialResponseEncryptionMetadata] = None,
    batchCredentialIssuance: Option[BatchCredentialIssuance] = None,
    display: Option[NonEmptyList[IssuerDisplay]] = None
) derives CanEqual

object CredentialIssuerMetadata {
  private given JsonKeyCodec[CredentialConfigurationId] = JsonCodecs.key(CredentialConfigurationId.either)

  given JsonValueCodec[CredentialIssuerMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
