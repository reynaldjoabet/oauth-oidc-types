package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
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
    authorizationDetails: Option[List[AuthorizationDetail]] = None,
    // RFC 9200 section 5.8.2 and RFC 9201 section 3.2
    aceProfile: Option[AceProfile] = None,
    cnf: Option[Confirmation] = None,
    rsCnf: Option[Confirmation] = None,
    // User-Managed Access (UMA) 2.0 Grant section 3.3.5
    pct: Option[PersistedClaimsToken] = None,
    upgraded: Option[Boolean] = None
) derives CanEqual

object TokenResponse {
  given JsonValueCodec[TokenResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
