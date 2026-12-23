package oidc.issuance

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// OpenID for Verifiable Credential Issuance 1.0.
//
// A wallet gets credentials, such as a diploma or an identity card, from an issuer. The issuer is an API of OAuth: the
// wallet is the client, and needs an access token.
//
// 1. The issuer can start with a CredentialOffer, in a link or a QR code that begins with CredentialOffer.Scheme.
// 2. The wallet gets an access token: with a code (GrantType.AuthorizationCode), or without a browser with the
//    PreAuthorizedCode of the offer (GrantType.PreAuthorizedCode).
// 3. It gets a CredentialNonce, and proves its keys with it.
// 4. It sends a CredentialRequest and gets a CredentialResponse: the credentials, or a TransactionId to ask with later.
// 5. It can tell the issuer with a NotificationRequest whether it stored them.

/** Names one of the `credential_configurations_supported` of an issuer (section 12.2.4). */
type CredentialConfigurationId = CredentialConfigurationId.T
object CredentialConfigurationId extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One of the `credential_identifiers` (section 6.2): names one credential that the access token is for. */
type CredentialIdentifier = CredentialIdentifier.T
object CredentialIdentifier extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `format` (appendix A). */
type CredentialFormat = CredentialFormat.T
object CredentialFormat extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** A W3C credential as a JWT. */
  val JwtVcJson: CredentialFormat = CredentialFormat("jwt_vc_json")

  /** A W3C credential with a Data Integrity proof, in JSON-LD. */
  val LdpVc: CredentialFormat = CredentialFormat("ldp_vc")

  /** A W3C credential as a JWT, in JSON-LD. */
  val JwtVcJsonLd: CredentialFormat = CredentialFormat("jwt_vc_json-ld")

  /** A mobile document of ISO/IEC 18013-5, such as a driving licence. */
  val MsoMdoc: CredentialFormat = CredentialFormat("mso_mdoc")

  /** An SD-JWT VC, whose holder can show only some of its claims. */
  val DcSdJwt: CredentialFormat = CredentialFormat("dc+sd-jwt")
}

/** One of the `cryptographic_binding_methods_supported` (section 12.2.4): how a credential names the key of its holder.
  * `did:` and a method, such as `did:example`, is one as well.
  */
type CryptographicBindingMethod = CryptographicBindingMethod.T
object CryptographicBindingMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The key itself, as a JSON Web Key. */
  val Jwk: CryptographicBindingMethod = CryptographicBindingMethod("jwk")

  /** The key itself, as a COSE key, for a mobile document. */
  val CoseKey: CryptographicBindingMethod = CryptographicBindingMethod("cose_key")
}

/** How a wallet proves that it has a key (appendix F). */
type ProofType = ProofType.T
object ProofType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** With a [[CredentialRequestProof]] for each key. */
  val Jwt: ProofType = ProofType("jwt")

  /** With a W3C Verifiable Presentation for each key. */
  val DiVp: ProofType = ProofType("di_vp")

  /** With one [[KeyAttestation]] for all keys, which someone else signed. */
  val Attestation: ProofType = ProofType("attestation")
}

/** How well keys, or the way a user unlocks them, resist an attack (appendix D.2). Other values are allowed. */
type AttackResistance = AttackResistance.T
object AttackResistance extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val High: AttackResistance          = AttackResistance("iso_18045_high")
  val Moderate: AttackResistance      = AttackResistance("iso_18045_moderate")
  val EnhancedBasic: AttackResistance = AttackResistance("iso_18045_enhanced-basic")
  val Basic: AttackResistance         = AttackResistance("iso_18045_basic")
}

/** An `issuer_state` (section 4.1.1), which connects an authorization request with an offer. Only the issuer knows what
  * is in it.
  */
type IssuerState = IssuerState.T
object IssuerState extends RefinedSubtype[String, MinLength[1] & MaxLength[4000]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `c_nonce` (section 7.2), which a key proof must contain. */
type CredentialNonce = CredentialNonce.T
object CredentialNonce extends RefinedSubtype[String, MinLength[1] & MaxLength[4000]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `transaction_id` (section 8.3), with which a wallet asks again for a credential that is not ready yet. */
type TransactionId = TransactionId.T
object TransactionId extends RefinedSubtype[String, MinLength[1] & MaxLength[4000]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `notification_id` (section 8.3), which names the credentials of one response. */
type NotificationId = NotificationId.T
object NotificationId extends RefinedSubtype[String, MinLength[1] & MaxLength[4000]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `input_mode` (section 4.1.1): what the user types. When it is missing: `numeric`. */
type InputMode = InputMode.T
object InputMode extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** Only digits. */
  val Numeric: InputMode = InputMode("numeric")

  /** Any characters. */
  val Text: InputMode = InputMode("text")
}

/** The `length` of a [[TransactionCodeValue]] (section 4.1.1). */
type TransactionCodeLength = TransactionCodeLength.T
object TransactionCodeLength extends RefinedSubtype[Int, Positive] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `description` of a [[TransactionCodeValue]] (section 4.1.1): how the user gets it, in at most 300 characters. */
type TransactionCodeDescription = TransactionCodeDescription.T
object TransactionCodeDescription extends RefinedSubtype[String, MaxLength[300]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `interval` (section 8.3): how many seconds to wait before asking again. More than 0. */
type RetryInterval = RetryInterval.T
object RetryInterval extends RefinedSubtype[Long, Positive] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `batch_size` (section 12.2.4): how many keys one request may have. At least 2. */
type BatchSize = BatchSize.T
object BatchSize extends RefinedSubtype[Int, GreaterEqual[2]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `uri` of a picture (section 12.2.4). It can be a `data:` URI, which holds the picture itself. */
type ImageUri = ImageUri.T
object ImageUri extends RefinedSubtype[String, UriText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A colour as in CSS, such as `#12107c` (section 12.2.4). Whether it is one is not checked, so check it before putting
  * it into a page.
  */
type CssColor = CssColor.T
object CssColor extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The place of an item in a list, counted from 0 (appendix C). */
type ItemIndex = ItemIndex.T
object ItemIndex extends RefinedSubtype[Int, Positive0] {
  given CanEqual[T, T] = CanEqual.derived
}
