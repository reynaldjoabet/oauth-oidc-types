package oauth.jose

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// JSON Object Signing and Encryption (JOSE) and JSON Web Tokens (JWT): the base of the other packages.

// The algorithms of JOSE. IANA keeps the lists, which grow, so any name is accepted and the common ones are constants. That
// a name is accepted here does not make it safe to use: choose the ones your server allows.

/** How a token is signed: `alg` (RFC 7518 section 3.1). */
type JwsAlgorithm = JwsAlgorithm.T
object JwsAlgorithm extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7518 section 3.1: public keys
  val RS256: JwsAlgorithm = JwsAlgorithm("RS256")
  val RS384: JwsAlgorithm = JwsAlgorithm("RS384")
  val RS512: JwsAlgorithm = JwsAlgorithm("RS512")
  val ES256: JwsAlgorithm = JwsAlgorithm("ES256")
  val ES384: JwsAlgorithm = JwsAlgorithm("ES384")
  val ES512: JwsAlgorithm = JwsAlgorithm("ES512")
  val PS256: JwsAlgorithm = JwsAlgorithm("PS256")
  val PS384: JwsAlgorithm = JwsAlgorithm("PS384")
  val PS512: JwsAlgorithm = JwsAlgorithm("PS512")
  // RFC 9864
  val Ed25519: JwsAlgorithm = JwsAlgorithm("Ed25519")
  val Ed448: JwsAlgorithm   = JwsAlgorithm("Ed448")
  // RFC 8037, now deprecated in favour of Ed25519
  val EdDSA: JwsAlgorithm = JwsAlgorithm("EdDSA")
  // RFC 8812
  val ES256K: JwsAlgorithm = JwsAlgorithm("ES256K")
  // RFC 9964: safe against quantum computers
  val MlDsa44: JwsAlgorithm = JwsAlgorithm("ML-DSA-44")
  val MlDsa65: JwsAlgorithm = JwsAlgorithm("ML-DSA-65")
  val MlDsa87: JwsAlgorithm = JwsAlgorithm("ML-DSA-87")
  // RFC 7518 section 3.1: a secret shared by both sides
  val HS256: JwsAlgorithm = JwsAlgorithm("HS256")
  val HS384: JwsAlgorithm = JwsAlgorithm("HS384")
  val HS512: JwsAlgorithm = JwsAlgorithm("HS512")
  // RFC 7518 section 3.6: not signed at all
  val NoSignature: JwsAlgorithm = JwsAlgorithm("none")

  private val sharedSecret: Set[JwsAlgorithm] = Set(HS256, HS384, HS512)
  private val publicKey: Set[JwsAlgorithm]    =
    Set(RS256, RS384, RS512, ES256, ES384, ES512, PS256, PS384, PS512, Ed25519, Ed448, EdDSA, ES256K) ++
      Set(MlDsa44, MlDsa65, MlDsa87)
  private val fapi2: Set[JwsAlgorithm] = Set(PS256, ES256, EdDSA, Ed25519)

  extension (algorithm: JwsAlgorithm) {

    /** Whether both sides have the same secret, so whoever can check a signature can also make one. False for a name
      * that has no constant here.
      */
    def usesSharedSecret: Boolean = sharedSecret.contains(algorithm)

    /** Whether a private key signs and its public key checks. False for `none`, and for a name that has no constant
      * here.
      *
      * Take the algorithm to check a token with from the key or your own settings, not from the token: otherwise an
      * attacker can use a public key as the secret of `HS256`.
      */
    def usesPublicKey: Boolean = publicKey.contains(algorithm)

    /** Whether the FAPI 2.0 Security Profile allows it for JWTs (section 5.4.1): `PS256`, `ES256`, and `EdDSA` with an
      * Ed25519 key. The name `EdDSA` does not say which curve the key has, so check that as well. The profile does not
      * list `Ed25519`, the newer name of the same algorithm (RFC 9864): counting it is our own reading.
      */
    def isAllowedByFapi2: Boolean = fapi2.contains(algorithm)
  }
}

/** How the key of an encrypted token is encrypted: `alg` (RFC 7518 section 4.1). */
type JweAlgorithm = JweAlgorithm.T
object JweAlgorithm extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val RsaOaep: JweAlgorithm      = JweAlgorithm("RSA-OAEP")
  val RsaOaep256: JweAlgorithm   = JweAlgorithm("RSA-OAEP-256")
  val EcdhEs: JweAlgorithm       = JweAlgorithm("ECDH-ES")
  val EcdhEsA128Kw: JweAlgorithm = JweAlgorithm("ECDH-ES+A128KW")
  val EcdhEsA192Kw: JweAlgorithm = JweAlgorithm("ECDH-ES+A192KW")
  val EcdhEsA256Kw: JweAlgorithm = JweAlgorithm("ECDH-ES+A256KW")
  val A128Kw: JweAlgorithm       = JweAlgorithm("A128KW")
  val A192Kw: JweAlgorithm       = JweAlgorithm("A192KW")
  val A256Kw: JweAlgorithm       = JweAlgorithm("A256KW")
  val Direct: JweAlgorithm       = JweAlgorithm("dir")
  val A128GcmKw: JweAlgorithm    = JweAlgorithm("A128GCMKW")
  val A192GcmKw: JweAlgorithm    = JweAlgorithm("A192GCMKW")
  val A256GcmKw: JweAlgorithm    = JweAlgorithm("A256GCMKW")
  // With a password
  val Pbes2Hs256A128Kw: JweAlgorithm = JweAlgorithm("PBES2-HS256+A128KW")
  val Pbes2Hs384A192Kw: JweAlgorithm = JweAlgorithm("PBES2-HS384+A192KW")
  val Pbes2Hs512A256Kw: JweAlgorithm = JweAlgorithm("PBES2-HS512+A256KW")
  // W3C Web Cryptography API
  val RsaOaep384: JweAlgorithm = JweAlgorithm("RSA-OAEP-384")
  val RsaOaep512: JweAlgorithm = JweAlgorithm("RSA-OAEP-512")
  // Deprecated by IANA
  val Rsa15: JweAlgorithm = JweAlgorithm("RSA1_5")
  // Use of HPKE with JOSE, approved as an RFC. Without KE, `alg` stands alone and there is no `enc`
  val Hpke0: JweAlgorithm   = JweAlgorithm("HPKE-0")
  val Hpke1: JweAlgorithm   = JweAlgorithm("HPKE-1")
  val Hpke2: JweAlgorithm   = JweAlgorithm("HPKE-2")
  val Hpke3: JweAlgorithm   = JweAlgorithm("HPKE-3")
  val Hpke4: JweAlgorithm   = JweAlgorithm("HPKE-4")
  val Hpke5: JweAlgorithm   = JweAlgorithm("HPKE-5")
  val Hpke6: JweAlgorithm   = JweAlgorithm("HPKE-6")
  val Hpke7: JweAlgorithm   = JweAlgorithm("HPKE-7")
  val Hpke0Ke: JweAlgorithm = JweAlgorithm("HPKE-0-KE")
  val Hpke1Ke: JweAlgorithm = JweAlgorithm("HPKE-1-KE")
  val Hpke2Ke: JweAlgorithm = JweAlgorithm("HPKE-2-KE")
  val Hpke3Ke: JweAlgorithm = JweAlgorithm("HPKE-3-KE")
  val Hpke5Ke: JweAlgorithm = JweAlgorithm("HPKE-5-KE")
  val Hpke7Ke: JweAlgorithm = JweAlgorithm("HPKE-7-KE")

  private val sharedSecret: Set[JweAlgorithm] =
    Set(A128Kw, A192Kw, A256Kw, Direct, A128GcmKw, A192GcmKw, A256GcmKw) ++
      Set(Pbes2Hs256A128Kw, Pbes2Hs384A192Kw, Pbes2Hs512A256Kw)
  private val publicKey: Set[JweAlgorithm] =
    Set(RsaOaep, RsaOaep256, RsaOaep384, RsaOaep512, Rsa15, EcdhEs, EcdhEsA128Kw, EcdhEsA192Kw, EcdhEsA256Kw) ++
      Set(Hpke0, Hpke1, Hpke2, Hpke3, Hpke4, Hpke5, Hpke6, Hpke7) ++
      Set(Hpke0Ke, Hpke1Ke, Hpke2Ke, Hpke3Ke, Hpke5Ke, Hpke7Ke)

  extension (algorithm: JweAlgorithm) {

    /** Whether both sides have the same secret or password. False for a name that has no constant here. */
    def usesSharedSecret: Boolean = sharedSecret.contains(algorithm)

    /** Whether anyone with the public key can encrypt, and only the holder of the private key can read. False for a
      * name that has no constant here.
      */
    def usesPublicKey: Boolean = publicKey.contains(algorithm)
  }
}

/** How the content of a token is encrypted: `enc` (RFC 7518 section 5.1). */
type JweEncryption = JweEncryption.T
object JweEncryption extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val A128CbcHs256: JweEncryption = JweEncryption("A128CBC-HS256")
  val A192CbcHs384: JweEncryption = JweEncryption("A192CBC-HS384")
  val A256CbcHs512: JweEncryption = JweEncryption("A256CBC-HS512")
  val A128Gcm: JweEncryption      = JweEncryption("A128GCM")
  val A192Gcm: JweEncryption      = JweEncryption("A192GCM")
  val A256Gcm: JweEncryption      = JweEncryption("A256GCM")
}

/** How the content of a token is made smaller before it is encrypted: `zip` (RFC 7516 section 4.1.3). Without it, it is
  * not.
  */
type JweCompression = JweCompression.T
object JweCompression extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  /** The DEFLATE algorithm of RFC 1951. */
  val Deflate: JweCompression = JweCompression("DEF")
}

// RFC 7519, JSON Web Token (JWT), and RFC 7515, JSON Web Signature (JWS). The hashes at the end are those of RFC 7638
// and RFC 8705.

/** Bytes as base64url text (RFC 7515 section 2). Refusing the empty one is our own rule. */
type Base64Url = Base64Url.T
object Base64Url extends RefinedSubtype[String, Base64UrlText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `jti`, which names one token (RFC 7519 section 4.1.7): any string, case-sensitive. The lengths are our own rule:
  * an empty one names nothing, and 255 is what Keycloak can store of a revoked token.
  */
type JwtId = JwtId.T
object JwtId extends RefinedSubtype[String, MinLength[1] & MaxLength[255]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `iss` (RFC 7519 section 4.1.1). Not always an authorization server: in a client assertion it is the client id.
  * For an authorization server, see [[oauth.Issuer]].
  */
type TokenIssuer = TokenIssuer.T
object TokenIssuer extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `sub` (RFC 7519 section 4.1.2), unique for one issuer. Case-sensitive. */
type Subject = Subject.T
object Subject extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One recipient in an `aud` (RFC 7519 section 4.1.3). Case-sensitive. */
type AudienceMember = AudienceMember.T
object AudienceMember extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A signed JWT that is no credential, such as `signed_metadata` or a `software_statement`. Only its shape is checked,
  * not the signature.
  */
type SignedJwt = SignedJwt.T
object SignedJwt extends RefinedSubtype[String, CompactJws] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An encrypted JSON Web Key, as in the `jwe` of a `cnf` (RFC 7800 section 3.3). Only its shape is checked. */
type EncryptedJwk = EncryptedJwk.T
object EncryptedJwk extends RefinedSubtype[String, CompactJwe] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `typ` in the header of a JWT (RFC 7515 section 4.1.9): the media type of the token, which says what kind it is.
  * Compare with [[JwtType.sameAs]]: `at+jwt` and `application/at+jwt` are the same type.
  */
type JwtType = JwtType.T
object JwtType extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 9068 section 2.1
  val AccessToken: JwtType = JwtType("at+jwt")
  // RFC 9449 section 4.2
  val DpopProof: JwtType = JwtType("dpop+jwt")
  // OpenID Connect Back-Channel Logout section 2.4. Only recommended, so a logout token may come without it
  val LogoutToken: JwtType = JwtType("logout+jwt")
  // RFC 8417 section 2.3
  val SecurityEventToken: JwtType = JwtType("secevent+jwt")
  // RFC 9101 section 10.8
  val RequestObject: JwtType = JwtType("oauth-authz-req+jwt")
  // RFC 9701 section 5
  val TokenIntrospection: JwtType = JwtType("token-introspection+jwt")
  // RFC 10070
  val ClientAuthentication: JwtType = JwtType("client-authentication+jwt")
  // RFC 9901, selective disclosure (SD-JWT)
  val KeyBinding: JwtType = JwtType("kb+jwt")
  // SD-JWT VC and Token Status List, approved as RFCs
  val DigitalCredential: JwtType = JwtType("dc+sd-jwt")
  val StatusList: JwtType        = JwtType("statuslist+jwt")
  // OpenID Federation
  val EntityStatement: JwtType              = JwtType("entity-statement+jwt")
  val ExplicitRegistrationResponse: JwtType = JwtType("explicit-registration-response+jwt")
  val JwkSet: JwtType                       = JwtType("jwk-set+jwt")
  val ResolveResponse: JwtType              = JwtType("resolve-response+jwt")
  val TrustMark: JwtType                    = JwtType("trust-mark+jwt")
  val TrustMarkDelegation: JwtType          = JwtType("trust-mark-delegation+jwt")
  val TrustMarkStatusResponse: JwtType      = JwtType("trust-mark-status-response+jwt")
  // OpenID Connect for Identity Assurance
  val ProvidedClaims: JwtType = JwtType("provided-claims+jwt")
  // OpenID for Verifiable Presentations and OpenID for Verifiable Credential Issuance
  val VerifierAttestation: JwtType      = JwtType("verifier-attestation+jwt")
  val CredentialIssuerMetadata: JwtType = JwtType("openidvci-issuer-metadata+jwt")
  val CredentialRequestProof: JwtType   = JwtType("openid4vci-proof+jwt")
  val KeyAttestation: JwtType           = JwtType("key-attestation+jwt")

  // Attestation-Based Client Authentication sections 4 and 5.1, a draft
  val ClientAttestation: JwtType      = JwtType("oauth-client-attestation+jwt")
  val ClientAttestationProof: JwtType = JwtType("oauth-client-attestation-pop+jwt")

  extension (jwtType: JwtType) {

    /** Whether both are the same type. A type without a `/` means the one that starts with `application/`, and upper
      * and lower case do not matter (RFC 7515 section 4.1.9).
      */
    def sameAs(other: JwtType): Boolean = mediaType(jwtType).equalsIgnoreCase(mediaType(other))
  }

  private def mediaType(jwtType: JwtType): String =
    if (jwtType.contains("/")) jwtType else s"application/$jwtType"
}

/** A `kid`, which names a key (RFC 7517 section 4.5). Its structure is up to whoever made it. */
type KeyId = KeyId.T
object KeyId extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The SHA-256 thumbprint of a public key (RFC 7638), as in `jkt` and `dpop_jkt` (RFC 9449 sections 6.1 and 10). */
type JwkThumbprint = JwkThumbprint.T
object JwkThumbprint extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived

  /** Prefix + thumbprint is the thumbprint as a URI (RFC 9278 section 3). */
  inline val UriPrefix = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"
}

/** The SHA-256 thumbprint of a client certificate, `x5t#S256` (RFC 8705 section 3.1). */
type CertificateThumbprint = CertificateThumbprint.T
object CertificateThumbprint extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived
}

// The parts of a JSON Web Key (JWK), RFC 7517 and RFC 7518. IANA keeps the lists.

/** A `kty`: the kind of a key (RFC 7517 section 4.1). */
type KeyType = KeyType.T
object KeyType extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7518 section 6.1
  val EllipticCurve: KeyType = KeyType("EC")
  val Rsa: KeyType           = KeyType("RSA")
  val Symmetric: KeyType     = KeyType("oct")
  // RFC 8037
  val OctetKeyPair: KeyType = KeyType("OKP")
  // RFC 9964
  val AlgorithmKeyPair: KeyType = KeyType("AKP")
}

/** A `crv`: the curve of a key (RFC 7518 section 6.2.1.1). */
type KeyCurve = KeyCurve.T
object KeyCurve extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val P256: KeyCurve = KeyCurve("P-256")
  val P384: KeyCurve = KeyCurve("P-384")
  val P521: KeyCurve = KeyCurve("P-521")
  // RFC 8037
  val Ed25519: KeyCurve = KeyCurve("Ed25519")
  val Ed448: KeyCurve   = KeyCurve("Ed448")
  val X25519: KeyCurve  = KeyCurve("X25519")
  val X448: KeyCurve    = KeyCurve("X448")
  // RFC 8812
  val Secp256k1: KeyCurve = KeyCurve("secp256k1")
}

/** A `use`: what a public key is for (RFC 7517 section 4.2). */
type KeyUse = KeyUse.T
object KeyUse extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val Signature: KeyUse  = KeyUse("sig")
  val Encryption: KeyUse = KeyUse("enc")
}

/** One of the `key_ops`: what a key may be used to do (RFC 7517 section 4.3). */
type KeyOperation = KeyOperation.T
object KeyOperation extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val Sign: KeyOperation       = KeyOperation("sign")
  val Verify: KeyOperation     = KeyOperation("verify")
  val Encrypt: KeyOperation    = KeyOperation("encrypt")
  val Decrypt: KeyOperation    = KeyOperation("decrypt")
  val WrapKey: KeyOperation    = KeyOperation("wrapKey")
  val UnwrapKey: KeyOperation  = KeyOperation("unwrapKey")
  val DeriveKey: KeyOperation  = KeyOperation("deriveKey")
  val DeriveBits: KeyOperation = KeyOperation("deriveBits")
}

// --- Rules ---

/** `StringOrURI` of RFC 7519 section 2: any text, but a URI if it contains a `:`. Refusing the empty one is our own
  * rule.
  */
type StringOrUri =
  DescribedAs[
    CompiledMatch["[^:]+|(?i)[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++"],
    "Should not be empty, and should be a URI if it contains ':'"
  ]
