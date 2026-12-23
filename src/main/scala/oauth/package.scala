package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// What the whole package shares: the values of RFC 6749, and after them the rules that the types here and in the other
// files are made of. Top-level definitions, which replace the package object of Scala 2.

// RFC 6749, The OAuth 2.0 Authorization Framework. Its appendix A gives the characters of each value. It allows an empty
// client id, client secret, user name and password; refusing those is our own rule.

/** A `client_id` (appendix A.1). */
type ClientId = ClientId.T
object ClientId extends RefinedSubtype[String, VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `client_secret` (appendix A.2). */
final class ClientSecret private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object ClientSecret extends CredentialCompanion[ClientSecret, VisibleAscii](new ClientSecret(_))

/** A `redirect_uri`: an absolute URI without a fragment (section 3.1.2). Refusing the schemes that a browser runs as
  * code is our own rule.
  */
type RedirectUri = RedirectUri.T
object RedirectUri
    extends RefinedSubtype[
      String,
      AbsoluteUri &
        DescribedAs[Not[
          Match["(?i)(?:javascript|data|vbscript):.*"]
        ], "Should not be a javascript, data or vbscript URI"]
    ] {
  given CanEqual[T, T] = CanEqual.derived
}

// ScopeToken and Scope are in Scope.scala, ResponseType in ResponseType.scala.

/** The `state` of an authorization request (appendix A.5). */
type State = State.T
object State extends RefinedSubtype[String, VisibleAscii] {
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
}

/** An authorization `code` (appendix A.11). */
final class AuthorizationCode private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object AuthorizationCode extends CredentialCompanion[AuthorizationCode, VisibleAscii](new AuthorizationCode(_))

/** An `access_token` (appendix A.12). */
final class AccessToken private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object AccessToken extends CredentialCompanion[AccessToken, VisibleAscii](new AccessToken(_))

/** The `username` of the password grant (appendix A.15). */
type Username = Username.T
object Username extends RefinedSubtype[String, OneLine] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `password` of the password grant (appendix A.16). */
final class Password private (value: String :| OneLine) extends Credential[OneLine](value)
object Password                                         extends CredentialCompanion[Password, OneLine](new Password(_))

/** A `refresh_token` (appendix A.17). */
final class RefreshToken private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object RefreshToken extends CredentialCompanion[RefreshToken, VisibleAscii](new RefreshToken(_))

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
object Seconds extends RefinedSubtype[Long, NotNegative] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

// The rules that several types share, with the names the RFCs give them where there is one.

/** Any text but the empty one. For values whose specification says only that they are strings. */
type NonEmpty = DescribedAs[MinLength[1], "Should not be empty"]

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

/** Zero or more. */
type NotNegative = DescribedAs[Positive0, "Should not be negative"]

/** An absolute URI, with or without a fragment. Like [[AbsoluteUri]] otherwise. */
type UriText =
  DescribedAs[
    Match["(?i)(?!https?:(?!//[^/?#@:]))[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an absolute URI"
  ]
