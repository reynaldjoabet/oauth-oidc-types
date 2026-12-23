package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// The refined types of the package and the credentials of RFC 6749, by specification, and after them the rules that the
// types here and in the other files are made of. Top-level definitions, which replace the package object of Scala 2.
// Documents and the other credentials are in files of their own.

// RFC 6749, The OAuth 2.0 Authorization Framework. Its appendix A gives the characters of each value. It allows an empty
// client id, client secret, user name and password; refusing those is our own rule.

/** A `client_id` (appendix A.1). */
type ClientId = ClientId.T
object ClientId extends RefinedSubtype[String, MaxLength[255] & VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `client_secret` (appendix A.2). */
final class ClientSecret private (value: String :| SecretText) extends Credential[SecretText](value)
object ClientSecret extends CredentialCompanion[ClientSecret, SecretText](new ClientSecret(_))

/** A `redirect_uri`: an absolute URI without a fragment (section 3.1.2). Refusing the schemes that a browser runs as
  * code is our own rule.
  */
type RedirectUri = RedirectUri.T
object RedirectUri
    extends RefinedSubtype[
      String,
      MaxLength[4000] & AbsoluteUri &
        DescribedAs[Not[
          Match["(?i)(?:javascript|data|vbscript):.*"]
        ], "Should not be a javascript, data or vbscript URI"]
    ] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `state` of an authorization request (appendix A.5). */
type State = State.T
object State extends RefinedSubtype[String, MaxLength[4000] & VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `error` code (appendix A.7). The list is open: extensions register their own, and any well-formed code can arrive
  * from another server. Those of OpenID Connect are in `oidc.OidcErrorCode`.
  */
type ErrorCode = ErrorCode.T
object ErrorCode extends RefinedSubtype[String, UnquotedAsciiWithSpaces] {
  given CanEqual[T, T] = CanEqual.derived

  // Authorization and token endpoints: RFC 6749 sections 4.1.2.1 and 5.2
  val InvalidRequest: ErrorCode     = ErrorCode("invalid_request")
  val UnauthorizedClient: ErrorCode = ErrorCode("unauthorized_client")
  val InvalidScope: ErrorCode       = ErrorCode("invalid_scope")
  // Authorization endpoint: RFC 6749 section 4.1.2.1. A device login can be denied as well (RFC 8628 section 3.5)
  val AccessDenied: ErrorCode            = ErrorCode("access_denied")
  val UnsupportedResponseType: ErrorCode = ErrorCode("unsupported_response_type")
  val ServerError: ErrorCode             = ErrorCode("server_error")
  val TemporarilyUnavailable: ErrorCode  = ErrorCode("temporarily_unavailable")
  // Token endpoint: RFC 6749 section 5.2
  val InvalidClient: ErrorCode        = ErrorCode("invalid_client")
  val InvalidGrant: ErrorCode         = ErrorCode("invalid_grant")
  val UnsupportedGrantType: ErrorCode = ErrorCode("unsupported_grant_type")
  // Protected resources: RFC 6750 section 3.1
  val InvalidToken: ErrorCode      = ErrorCode("invalid_token")
  val InsufficientScope: ErrorCode = ErrorCode("insufficient_scope")
  // Revocation: RFC 7009 section 2.2.1
  val UnsupportedTokenType: ErrorCode = ErrorCode("unsupported_token_type")
  // Client registration: RFC 7591 section 3.2.2
  val InvalidRedirectUri: ErrorCode          = ErrorCode("invalid_redirect_uri")
  val InvalidClientMetadata: ErrorCode       = ErrorCode("invalid_client_metadata")
  val InvalidSoftwareStatement: ErrorCode    = ErrorCode("invalid_software_statement")
  val UnapprovedSoftwareStatement: ErrorCode = ErrorCode("unapproved_software_statement")
  // Device login: RFC 8628 section 3.5
  val AuthorizationPending: ErrorCode = ErrorCode("authorization_pending")
  val SlowDown: ErrorCode             = ErrorCode("slow_down")
  val ExpiredToken: ErrorCode         = ErrorCode("expired_token")
  // RFC 8707 section 2
  val InvalidTarget: ErrorCode = ErrorCode("invalid_target")
  // RFC 9396 section 5
  val InvalidAuthorizationDetails: ErrorCode = ErrorCode("invalid_authorization_details")
  // RFC 9449 sections 5 and 8
  val InvalidDpopProof: ErrorCode = ErrorCode("invalid_dpop_proof")
  val UseDpopNonce: ErrorCode     = ErrorCode("use_dpop_nonce")
  // RFC 9470 section 3
  val InsufficientUserAuthentication: ErrorCode = ErrorCode("insufficient_user_authentication")
  // RFC 9200 section 5.8.3
  val UnsupportedPopKey: ErrorCode       = ErrorCode("unsupported_pop_key")
  val IncompatibleAceProfiles: ErrorCode = ErrorCode("incompatible_ace_profiles")
  // User-Managed Access (UMA) 2.0 Grant section 3.3.6
  val NeedInfo: ErrorCode         = ErrorCode("need_info")
  val RequestDenied: ErrorCode    = ErrorCode("request_denied")
  val RequestSubmitted: ErrorCode = ErrorCode("request_submitted")
}

/** An authorization `code` (appendix A.11). */
final class AuthorizationCode private (value: String :| SecretText) extends Credential[SecretText](value)
object AuthorizationCode extends CredentialCompanion[AuthorizationCode, SecretText](new AuthorizationCode(_))

/** An `access_token` (appendix A.12). */
final class AccessToken private (value: String :| TokenText) extends Credential[TokenText](value)
object AccessToken extends CredentialCompanion[AccessToken, TokenText](new AccessToken(_))

/** The `username` of the password grant (appendix A.15). */
type Username = Username.T
object Username extends RefinedSubtype[String, MaxLength[255] & OneLine] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `password` of the password grant (appendix A.16). */
final class Password private (value: String :| PasswordText) extends Credential[PasswordText](value)
object Password extends CredentialCompanion[Password, PasswordText](new Password(_))

/** A `refresh_token` (appendix A.17). */
final class RefreshToken private (value: String :| TokenText) extends Credential[TokenText](value)
object RefreshToken extends CredentialCompanion[RefreshToken, TokenText](new RefreshToken(_))

/** A `grant_type` (appendix A.10): a name, or a URI for an extension. */
type GrantType = GrantType.T
object GrantType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6749
  val AuthorizationCode: GrantType = GrantType("authorization_code")
  val RefreshToken: GrantType      = GrantType("refresh_token")
  val ClientCredentials: GrantType = GrantType("client_credentials")
  val Password: GrantType          = GrantType("password")
  val Implicit: GrantType          = GrantType("implicit")
  // RFC 7523 section 2.1
  val JwtBearer: GrantType = GrantType("urn:ietf:params:oauth:grant-type:jwt-bearer")
  // RFC 7522 section 2.1
  val Saml2Bearer: GrantType = GrantType("urn:ietf:params:oauth:grant-type:saml2-bearer")
  // RFC 8628 section 3.4
  val DeviceCode: GrantType = GrantType("urn:ietf:params:oauth:grant-type:device_code")
  // RFC 8693 section 2.1
  val TokenExchange: GrantType = GrantType("urn:ietf:params:oauth:grant-type:token-exchange")
  // OpenID Connect CIBA section 4
  val Ciba: GrantType = GrantType("urn:openid:params:grant-type:ciba")
  // User-Managed Access (UMA) 2.0 Grant section 3.3.1
  val UmaTicket: GrantType = GrantType("urn:ietf:params:oauth:grant-type:uma-ticket")
  // OpenID for Verifiable Credential Issuance section 4.1.1
  val PreAuthorizedCode: GrantType = GrantType("urn:ietf:params:oauth:grant-type:pre-authorized_code")
}

/** A `token_type` (appendix A.13), which says how to use an access token. Compare with [[TokenType.sameAs]]: `bearer`
  * and `Bearer` are the same type.
  */
type TokenType = TokenType.T
object TokenType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6750
  val Bearer: TokenType = TokenType("Bearer")
  // RFC 9449
  val DPoP: TokenType = TokenType("DPoP")
  // RFC 8693 section 2.2.1: the issued token is not an access token
  val NotApplicable: TokenType = TokenType("N_A")
  // RFC 9200 section 8.6
  val PoP: TokenType = TokenType("PoP")

  extension (tokenType: TokenType) {

    /** Whether both are the same type. Upper and lower case do not matter (RFC 6749 section 5.1). */
    def sameAs(other: TokenType): Boolean = tokenType.equalsIgnoreCase(other)
  }
}

/** An `error_description` (appendix A.8), for the developer of the client and not for its user. */
type ErrorDescription = ErrorDescription.T
object ErrorDescription extends RefinedSubtype[String, UnquotedAsciiWithSpaces] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A length of time in whole seconds, such as `expires_in` (appendix A.14) or `max_age`. */
type Seconds = Seconds.T
object Seconds extends RefinedSubtype[Long, Positive0] {
  given CanEqual[T, T] = CanEqual.derived
}

// How the user signed in. The claims come from OpenID Connect, and RFC 9068 and RFC 9470 use them in access tokens.

/** An authentication context class, `acr` (OpenID Connect Core section 2). It has no white space, because `acr_values`
  * is a list separated by spaces (section 3.1.2.1).
  */
type Acr = Acr.T
object Acr extends RefinedSubtype[String, DescribedAs[Match["\\S+"], "Should not be empty or contain white space"]] {
  given CanEqual[T, T] = CanEqual.derived

  // OpenID Connect Extended Authentication Profile (EAP) ACR Values section 2
  val PhishingResistant: Acr                  = Acr("phr")
  val PhishingResistantHardwareProtected: Acr = Acr("phrh")
}

/** An authentication method, one of the `amr` (OpenID Connect Core section 2; RFC 8176). IANA keeps the list. */
type Amr = Amr.T
object Amr extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 8176 section 2
  val Face: Amr              = Amr("face")
  val Fingerprint: Amr       = Amr("fpt")
  val Location: Amr          = Amr("geo")
  val HardwareKey: Amr       = Amr("hwk")
  val Iris: Amr              = Amr("iris")
  val KnowledgeQuestion: Amr = Amr("kba")
  val MultipleChannels: Amr  = Amr("mca")
  val MultipleFactors: Amr   = Amr("mfa")
  val OneTimePassword: Amr   = Amr("otp")
  val Pin: Amr               = Amr("pin")
  val Password: Amr          = Amr("pwd")
  val RiskBased: Amr         = Amr("rba")
  val Retina: Amr            = Amr("retina")
  val SmartCard: Amr         = Amr("sc")
  val Sms: Amr               = Amr("sms")
  val SoftwareKey: Amr       = Amr("swk")
  val Telephone: Amr         = Amr("tel")
  val UserPresence: Amr      = Amr("user")
  val Voice: Amr             = Amr("vbm")
  val WindowsIntegrated: Amr = Amr("wia")
  // OpenID Connect Extended Authentication Profile (EAP) ACR Values
  val ProofOfPossession: Amr = Amr("pop")
}

// RFC 8414 section 2 and RFC 9207.

/** The issuer identifier of an authorization server: an https URL without query or fragment. Compared as text,
  * character by character (RFC 9207 section 2.4), so it is kept as it was written.
  */
type Issuer = Issuer.T
object Issuer extends RefinedSubtype[String, IssuerText] {
  given CanEqual[T, T] = CanEqual.derived
}

// How a client proves who it is: RFC 7591 section 2, RFC 7521, RFC 7523 and RFC 8705.

/** A `token_endpoint_auth_method`. IANA keeps the list. */
type ClientAuthenticationMethod = ClientAuthenticationMethod.T
object ClientAuthenticationMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7591 section 2
  val Public: ClientAuthenticationMethod            = ClientAuthenticationMethod("none")
  val ClientSecretBasic: ClientAuthenticationMethod = ClientAuthenticationMethod("client_secret_basic")
  val ClientSecretPost: ClientAuthenticationMethod  = ClientAuthenticationMethod("client_secret_post")
  // OpenID Connect Core section 9
  val ClientSecretJwt: ClientAuthenticationMethod = ClientAuthenticationMethod("client_secret_jwt")
  val PrivateKeyJwt: ClientAuthenticationMethod   = ClientAuthenticationMethod("private_key_jwt")
  // RFC 8705 sections 2.1.1 and 2.2.1
  val TlsClientAuth: ClientAuthenticationMethod           = ClientAuthenticationMethod("tls_client_auth")
  val SelfSignedTlsClientAuth: ClientAuthenticationMethod = ClientAuthenticationMethod("self_signed_tls_client_auth")
}

/** A `client_assertion_type`: an absolute URI (RFC 7521 section 4.2). */
type ClientAssertionType = ClientAssertionType.T
object ClientAssertionType extends RefinedSubtype[String, AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7523 section 2.2
  val JwtBearer: ClientAssertionType = ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
  // RFC 7522 section 2.2
  val Saml2Bearer: ClientAssertionType = ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:saml2-bearer")
}

// RFC 7591, OAuth 2.0 Dynamic Client Registration Protocol, and RFC 7592, its management protocol.

/** A `software_id` (RFC 7591 section 2), the same for every installation of a client. */
type SoftwareId = SoftwareId.T
object SoftwareId extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `software_version` (RFC 7591 section 2). Only compared for equality. */
type SoftwareVersion = SoftwareVersion.T
object SoftwareVersion extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One of the `contacts` (RFC 7591 section 2): a way to reach those responsible, usually an e-mail address. */
type Contact = Contact.T
object Contact extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

// RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP). `jkt` is a [[JwkThumbprint]].

/** The nonce a server asks to have in the next proof, in the `DPoP-Nonce` header (section 8.1). */
type DpopNonce = DpopNonce.T
object DpopNonce extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `ath`: the SHA-256 hash of the access token sent along with the proof (section 4.2). */
type AccessTokenHash = AccessTokenHash.T
object AccessTokenHash extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `htm`: the method of the request (section 4.2), a `token` of RFC 9110 section 5.6.2. Case-sensitive. */
type HttpMethod = HttpMethod.T
object HttpMethod
    extends RefinedSubtype[String, DescribedAs[Match["[A-Za-z0-9!#$%&'*+.^_`|~-]+"], "Should be an HTTP method"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `htu`: the URL of the request without query and fragment (section 4.2). */
type HttpTargetUri = HttpTargetUri.T
object HttpTargetUri extends RefinedSubtype[String, HttpTargetText] {
  given CanEqual[T, T] = CanEqual.derived
}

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
  * For an authorization server, see [[Issuer]].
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

// RFC 7636, Proof Key for Code Exchange (PKCE).

/** A `code_challenge` (section 4.2), made from a [[CodeVerifier]]. */
type CodeChallenge = CodeChallenge.T
object CodeChallenge extends RefinedSubtype[String, PkceText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `code_challenge_method` (section 4.2). IANA keeps the list. */
type CodeChallengeMethod = CodeChallengeMethod.T
object CodeChallengeMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val S256: CodeChallengeMethod = CodeChallengeMethod("S256")
  // The challenge is the verifier itself. Only for a client that cannot compute SHA-256 (section 4.2).
  val Plain: CodeChallengeMethod = CodeChallengeMethod("plain")
}

// RFC 9728, OAuth 2.0 Protected Resource Metadata.

/** How a bearer token can be sent to an API: one of the `bearer_methods_supported` (section 2). */
type BearerMethod = BearerMethod.T
object BearerMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Header: BearerMethod = BearerMethod("header")
  val Body: BearerMethod   = BearerMethod("body")
  val Query: BearerMethod  = BearerMethod("query")
}

/** A name for people to read, such as `resource_name` or `client_name`. Another party can choose it, so escape it
  * before showing it on a page.
  */
type DisplayText = DisplayText.T
object DisplayText extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

// RFC 9101, The OAuth 2.0 Authorization Framework: JWT-Secured Authorization Request (JAR).

/** A `request`: the parameters of an authorization request in a signed or encrypted JWT (section 2.1). */
type RequestObject = RequestObject.T
object RequestObject extends RefinedSubtype[String, JwtText] {
  given CanEqual[T, T] = CanEqual.derived
}

// RFC 8707, Resource Indicators for OAuth 2.0.

/** A `resource`: an absolute URI without a fragment (section 2). */
type ResourceUri = ResourceUri.T
object ResourceUri extends RefinedSubtype[String, MaxLength[4000] & AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived
}

// The names in a `response_type`, and how the response is sent. ResponseType is in ResponseType.scala.

/** One name in a `response_type`: a `response-name` (RFC 6749 appendix A.3). */
type ResponseName = ResponseName.T
object ResponseName
    extends RefinedSubtype[String, DescribedAs[Match[
      "[A-Za-z0-9_]+"
    ], "Should be letters, digits or '_', and not empty"]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6749 section 3.1.1
  val Code: ResponseName  = ResponseName("code")
  val Token: ResponseName = ResponseName("token")
  // OAuth 2.0 Multiple Response Type Encoding Practices
  val IdToken: ResponseName    = ResponseName("id_token")
  val NoResponse: ResponseName = ResponseName("none")
  // OpenID for Verifiable Presentations section 8
  val VpToken: ResponseName = ResponseName("vp_token")
}

/** A `response_mode`: how the authorization response reaches the client. */
type ResponseMode = ResponseMode.T
object ResponseMode extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // OAuth 2.0 Multiple Response Type Encoding Practices section 2.1
  val Query: ResponseMode    = ResponseMode("query")
  val Fragment: ResponseMode = ResponseMode("fragment")
  // OAuth 2.0 Form Post Response Mode
  val FormPost: ResponseMode = ResponseMode("form_post")
  // JWT Secured Authorization Response Mode (JARM) section 2.3
  val Jwt: ResponseMode         = ResponseMode("jwt")
  val QueryJwt: ResponseMode    = ResponseMode("query.jwt")
  val FragmentJwt: ResponseMode = ResponseMode("fragment.jwt")
  val FormPostJwt: ResponseMode = ResponseMode("form_post.jwt")
  // OpenID for Verifiable Presentations section 8 and appendix A
  val DirectPost: ResponseMode    = ResponseMode("direct_post")
  val DirectPostJwt: ResponseMode = ResponseMode("direct_post.jwt")
  val DcApi: ResponseMode         = ResponseMode("dc_api")
  val DcApiJwt: ResponseMode      = ResponseMode("dc_api.jwt")
}

// RFC 9396, OAuth 2.0 Rich Authorization Requests.

/** The `type` of an `authorization_details` entry (section 2), such as `payment_initiation` or a URI. */
type AuthorizationDetailType = AuthorizationDetailType.T
object AuthorizationDetailType extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

// The items of a `scope`. Scope is in Scope.scala.

/** One scope, a `scope-token` (RFC 6749 section 3.3). */
type ScopeToken = ScopeToken.T
object ScopeToken extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // User-Managed Access (UMA) 2.0 Federated Authorization section 1.2. Those of OpenID Connect are in oidc.OidcScope
  val UmaProtection: ScopeToken = ScopeToken("uma_protection")
}

// RFC 8693, OAuth 2.0 Token Exchange. Its response is a [[TokenResponse]] with an `issued_token_type`.

/** What kind of token something is, such as `subject_token_type`: a URI (section 3). */
type TokenTypeId = TokenTypeId.T
object TokenTypeId extends RefinedSubtype[String, AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived

  val AccessToken: TokenTypeId  = TokenTypeId("urn:ietf:params:oauth:token-type:access_token")
  val RefreshToken: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:refresh_token")
  val IdToken: TokenTypeId      = TokenTypeId("urn:ietf:params:oauth:token-type:id_token")
  val Saml1: TokenTypeId        = TokenTypeId("urn:ietf:params:oauth:token-type:saml1")
  val Saml2: TokenTypeId        = TokenTypeId("urn:ietf:params:oauth:token-type:saml2")
  val Jwt: TokenTypeId          = TokenTypeId("urn:ietf:params:oauth:token-type:jwt")
}

// RFC 6749 section 5.2, the page about an error in an ErrorResponse.

/** An `error_uri` (RFC 6749 appendix A.9), a page about the error. The RFC also allows a relative one; an absolute http
  * or https URL is our own rule.
  */
type ErrorUri = ErrorUri.T
object ErrorUri extends RefinedSubtype[String, WebText] {
  given CanEqual[T, T] = CanEqual.derived
}

// RFC 7009, OAuth 2.0 Token Revocation. RFC 7662 (introspection) uses the hint as well.

/** A `token_type_hint` (section 2.1). A server may ignore it. IANA keeps the list. */
type TokenTypeHint = TokenTypeHint.T
object TokenTypeHint extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val AccessToken: TokenTypeHint  = TokenTypeHint("access_token")
  val RefreshToken: TokenTypeHint = TokenTypeHint("refresh_token")
  // User-Managed Access (UMA) 2.0 Grant section 3.7
  val PersistedClaimsToken: TokenTypeHint = TokenTypeHint("pct")
}

// The URLs that several specifications use.

/** An https URL with a host and no fragment, such as an endpoint or a `jwks_uri`. */
type HttpsUrl = HttpsUrl.T
object HttpsUrl extends RefinedSubtype[String, HttpsText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The address of a page or a picture for people: http or https, with an optional fragment. */
type WebUrl = WebUrl.T
object WebUrl extends RefinedSubtype[String, WebText] {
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

// Values of specifications that extend several of the documents.

/** One of the `client_registration_types` (OpenID Federation section 5.1.2). */
type ClientRegistrationType = ClientRegistrationType.T
object ClientRegistrationType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Automatic: ClientRegistrationType = ClientRegistrationType("automatic")
  val Explicit: ClientRegistrationType  = ClientRegistrationType("explicit")
}

/** A `request_uri_method` (OpenID for Verifiable Presentations section 5.1). Case-sensitive. */
type RequestUriMethod = RequestUriMethod.T
object RequestUriMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Get: RequestUriMethod  = RequestUriMethod("get")
  val Post: RequestUriMethod = RequestUriMethod("post")
}

/** An `ace_profile`: how a constrained device and an API protect their messages (RFC 9200 section 5.8.4.3). IANA keeps
  * the list.
  */
type AceProfile = AceProfile.T
object AceProfile extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 9202
  val CoapDtls: AceProfile = AceProfile("coap_dtls")
  // RFC 9203
  val CoapOscore: AceProfile = AceProfile("coap_oscore")
  // RFC 9431
  val MqttTls: AceProfile = AceProfile("mqtt_tls")
}

/** A `vot`: how sure the server is of who the user is, such as `P1.Cc.Ac` (RFC 8485 section 3). Only that it is not
  * empty is checked.
  */
type VectorOfTrust = VectorOfTrust.T
object VectorOfTrust extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The status of a token in a Token Status List, approved as an RFC. 3 and 12 to 15 are for the application. */
type TokenStatus = TokenStatus.T
object TokenStatus extends RefinedSubtype[Int, Positive0] {
  given CanEqual[T, T] = CanEqual.derived

  val Valid: TokenStatus     = TokenStatus(0)
  val Invalid: TokenStatus   = TokenStatus(1)
  val Suspended: TokenStatus = TokenStatus(2)
}

// --- Rules ---

// The rules that several types share, with the names the RFCs give them where there is one.

// The specifications give most values no longest length. The limits here are our own rule, taken from the defaults of
// Keycloak (commit 7557281) and Duende IdentityServer (commit b40bb61). Where both have one, it is the larger. A type
// without a limit has none in either, or only one that values of other servers can exceed.
//
// - 255: Keycloak's columns for a client id and the id of a revoked token, its user profile, and its `login_hint`
// - 512: Keycloak's `request_uri`
// - 4000: Keycloak's other request parameters, and Duende's DPoP proof
// - 51200: Duende's JWT. Keycloak has 20000 for tokens in a request

/** A secret or code that a client sends. */
type SecretText = MaxLength[4000] & VisibleAscii

/** The `password` of RFC 6749 appendix A.16. */
type PasswordText = MaxLength[4000] & OneLine

/** A token of any kind. */
type TokenText = MaxLength[51200] & VisibleAscii

/** A JWT that is sent as a token. */
type JwtText = MaxLength[51200] & CompactJwt

/** A DPoP proof. */
type ProofText = MaxLength[4000] & CompactJws

/** A `request_uri`. */
type RequestUriText = MaxLength[512] & UriText

/** The random part of a `request_uri`: with its prefix of 34 characters, it still fits in [[RequestUriText]]. */
type RequestUriReferenceText = MaxLength[478] & Base64UrlText

/** `1*VSCHAR` of RFC 6749 appendix A: printable ASCII and spaces. */
type VisibleAscii = DescribedAs[Match["[\\x20-\\x7E]+"], "Should be printable ASCII, and not empty"]

/** `1*NQCHAR` of RFC 6749 appendix A. */
type UnquotedAscii =
  DescribedAs[
    Match["[\\x21\\x23-\\x5B\\x5D-\\x7E]+"],
    "Should be printable ASCII without spaces, quotes or backslashes, and not empty"
  ]

/** `1*NQSCHAR` of RFC 6749 appendix A. */
type UnquotedAsciiWithSpaces =
  DescribedAs[
    Match["[\\x20\\x21\\x23-\\x5B\\x5D-\\x7E]+"],
    "Should be printable ASCII without quotes or backslashes, and not empty"
  ]

/** `1*UNICODECHARNOCRLF` of RFC 6749 appendix A: any text on one line, without control characters below U+0080. */
type OneLine =
  DescribedAs[
    Match["[\\x09\\x20-\\x7E\\x{80}-\\x{D7FF}\\x{E000}-\\x{FFFD}\\x{10000}-\\x{10FFFF}]+"],
    "Should be one line of text, and not empty"
  ]

/** Base64url without padding (RFC 7515 section 2). One character left over after groups of four cannot be the end of
  * any bytes. `*+` keeps the regex from using the stack for each group, so long text is safe.
  */
type Base64UrlText =
  DescribedAs[
    Match["(?=.)(?:[A-Za-z0-9_-]{4})*+(?:[A-Za-z0-9_-]{2,3})?"],
    "Should be base64url without padding, and not empty"
  ]

/** `43*128unreserved` (RFC 7636 sections 4.1 and 4.2). */
type PkceText =
  DescribedAs[Match["[A-Za-z0-9._~-]{43,128}"], "Should be 43 to 128 letters, digits, '-', '.', '_' or '~'"]

/** An absolute URI without a fragment: `absolute-URI` of RFC 3986 section 4.3. It checks the characters, and that an
  * http or https URI has a host (RFC 9110 section 4.2), but not where in the URI each character is. Nothing after the
  * scheme, as in `a:`, is refused: that is our own rule.
  */
type AbsoluteUri =
  DescribedAs[
    Match["(?i)(?!https?:(?!//[^/?@:]))[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an absolute URI without a fragment"
  ]

/** An https URL with a host and no fragment. It checks the characters, not where in the URL each one is. */
type HttpsText =
  DescribedAs[
    Match["(?i)https://(?![/?:@])(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an https URL with a host and no fragment"
  ]

/** An https URL with a host, and no query or fragment. */
type IssuerText =
  DescribedAs[
    Match["(?i)https://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an https URL with a host and no query or fragment"
  ]

/** An http or https URL with a host. It may have a fragment. */
type WebText =
  DescribedAs[
    Match["(?i)https?://(?![/?#:@])(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an http or https URL with a host"
  ]

/** An http or https URL with a host, and no query or fragment. */
type HttpTargetText =
  DescribedAs[
    Match["(?i)https?://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an http or https URL with a host and no query or fragment"
  ]

/** `StringOrURI` of RFC 7519 section 2: any text, but a URI if it contains a `:`. Refusing the empty one is our own
  * rule.
  */
type StringOrUri =
  DescribedAs[
    Match["[^:]+|(?i)[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should not be empty, and should be a URI if it contains ':'"
  ]

/** `b64token` of RFC 6750 section 2.1, what fits in an `Authorization: Bearer` header. */
type Token68 =
  DescribedAs[Match["[A-Za-z0-9._~+/-]+=*"], "Should be letters, digits, '-', '.', '_', '~', '+' or '/', then only '='"]

/** A SHA-256 hash, 32 bytes, as base64url text without padding (RFC 7515 section 2). */
type Sha256Text = DescribedAs[Match["[A-Za-z0-9_-]{43}"], "Should be a SHA-256 hash in base64url: 43 characters"]

/** A signed JWT in compact form (RFC 7515 section 7.1): three base64url parts. The signature is empty with the
  * algorithm `none`, and such a JWT is refused.
  */
type CompactJws =
  DescribedAs[Match["[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"], "Should be a signed JWT in compact form"]

/** A JWT in compact form: signed, in three parts, or encrypted, in five (RFC 7516 section 7.1), whose second part is
  * empty for some algorithms.
  */
type CompactJwt =
  DescribedAs[
    Match["[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+|[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]+){3}"],
    "Should be a signed or encrypted JWT in compact form"
  ]

/** An absolute URI, with or without a fragment. Like [[AbsoluteUri]] otherwise. */
type UriText =
  DescribedAs[
    Match["(?i)(?!https?:(?!//[^/?#@:]))[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an absolute URI"
  ]
