package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** A credential that an issuer offers (section 12.2.4), with the members that its format adds (appendix A).
  *
  * @param scope
  *   asks for this credential, instead of a [[Oid4vcAuthorizationDetail]]
  * @param credentialSigningAlgValuesSupported
  *   names of algorithms, or their numbers for a mobile document
  * @param cryptographicBindingMethodsSupported
  *   when it is missing, the credential is not bound to a key, and whoever has it can use it
  * @param proofTypesSupported
  *   there exactly when the one before is
  * @param credentialDefinition
  *   for the W3C formats: the `type` of the credential, and its `@context` in JSON-LD
  * @param doctype
  *   for a mobile document: its type, such as `org.iso.18013.5.1.mDL`
  * @param vct
  *   for an SD-JWT VC: its type
  */
final case class CredentialConfiguration(
    format: CredentialFormat,
    scope: Option[ScopeToken] = None,
    credentialSigningAlgValuesSupported: Option[NonEmptyList[JsonValue]] = None,
    cryptographicBindingMethodsSupported: Option[NonEmptyList[CryptographicBindingMethod]] = None,
    proofTypesSupported: Option[Map[ProofType, ProofTypeSupport]] = None,
    credentialMetadata: Option[CredentialMetadata] = None,
    credentialDefinition: Option[JsonObject] = None,
    doctype: Option[String] = None,
    vct: Option[String] = None
) derives CanEqual

object CredentialConfiguration {
  private given JsonKeyCodec[ProofType] = JsonCodecs.key(ProofType.either)

  given JsonValueCodec[CredentialConfiguration] = JsonCodecMaker.make(JsonCodecs.config)
}
