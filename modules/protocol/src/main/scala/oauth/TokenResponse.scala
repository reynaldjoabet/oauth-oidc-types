package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.grants.GrantId
import oauth.jose.*
import oauth.uma.*

/** The answer to a token request (RFC 6749 section 5.1). With OpenID Connect, see `oidc.OpenIdTokenResponse`.
  *
  * @param tokenType
  *   how to use the access token
  * @param expiresIn
  *   how long the access token works
  * @param refreshToken
  *   for new access tokens without the user
  * @param scope
  *   what was granted. When it is missing, that is what was asked for
  * @param issuedTokenType
  *   what kind of token `accessToken` is, after a token exchange
  * @param authorizationDetails
  *   what was granted in detail. The server may leave values out
  * @param aceProfile
  *   how the client and the API protect their messages
  * @param cnf
  *   the key that the access token is bound to
  * @param rsCnf
  *   the key that the API proves its identity with
  * @param pct
  *   for later requests of the same client, so that the user is not asked for the same claims again
  * @param upgraded
  *   whether this token includes the permissions of the one that the client sent along
  * @param grantId
  *   names what the user agreed to, so that the client can look at it, change it or revoke it later
  */
final case class TokenResponse(
    accessToken: AccessToken,
    tokenType: TokenType,
    expiresIn: Option[Seconds] = None,
    refreshToken: Option[RefreshToken] = None,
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
    upgraded: Option[Boolean] = None,
    // Grant Management for OAuth 2.0 section 5.5, a draft
    grantId: Option[GrantId] = None
) derives CanEqual

object TokenResponse {
  given JsonValueCodec[TokenResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
