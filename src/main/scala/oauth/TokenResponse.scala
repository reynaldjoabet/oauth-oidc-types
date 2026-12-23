package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given

/** The answer to a token request (RFC 6749 section 5.1). With OpenID Connect, see `oidc.OpenIdTokenResponse`. */
final case class TokenResponse(
    accessToken: AccessToken,
    tokenType: TokenType,
    expiresIn: Option[Seconds] = None,
    refreshToken: Option[RefreshToken] = None,
    // When it is missing, the scope is the one that was asked for.
    scope: Option[Scope] = None,
    // Token exchange (RFC 8693 section 2.2.1)
    issuedTokenType: Option[TokenTypeId] = None,
    // RFC 9396 section 7
    authorizationDetails: Option[List[AuthorizationDetail]] = None
) derives CanEqual

object TokenResponse {
  given JsonValueCodec[TokenResponse] = JsonCodecMaker.make(JsonCodecs.config)
}

/** The refusal of a token request, and of the other endpoints that answer like it (RFC 6749 section 5.2). */
final case class ErrorResponse(
    error: ErrorCode,
    errorDescription: Option[ErrorDescription] = None,
    errorUri: Option[ErrorUri] = None
) derives CanEqual

object ErrorResponse {
  given JsonValueCodec[ErrorResponse] = JsonCodecMaker.make(JsonCodecs.config)
}

/** An `error_uri` (RFC 6749 appendix A.9), a page about the error. The RFC also allows a relative one; an absolute http
  * or https URL is our own rule.
  */
type ErrorUri = ErrorUri.T
object ErrorUri extends RefinedSubtype[String, WebText] {
  given CanEqual[T, T] = CanEqual.derived
}
