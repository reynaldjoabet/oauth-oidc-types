package oidc.jarm

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.jose.*
import oauth.JsonCodecs.given
import oidc.logout.*
import oidc.*

// JWT Secured Authorization Response Mode for OAuth 2.0 (JARM).

/** The claims of an authorization response that is a JWT (section 2.1), the `response` parameter. The client asks for
  * one with a [[oauth.ResponseMode]] such as `query.jwt`. The members after `exp` are those the response would have
  * without the JWT: which ones depends on the response type, and on whether there is an `error`.
  *
  * @param iss
  *   the authorization server. The client checks that it is the one it sent the user to
  * @param aud
  *   the client. It checks that it is the one meant
  * @param exp
  *   the client refuses the response after this. At most 10 minutes are recommended
  * @param state
  *   what the client sent in its request, also when there is an error
  */
final case class AuthorizationResponseClaims(
    iss: Issuer,
    aud: Audience,
    exp: Instant,
    state: Option[State] = None,
    // RFC 6749 section 4.1.2
    code: Option[AuthorizationCode] = None,
    // RFC 6749 section 4.2.2
    accessToken: Option[AccessToken] = None,
    tokenType: Option[TokenType] = None,
    expiresIn: Option[Seconds] = None,
    scope: Option[Scope] = None,
    // OpenID Connect Core section 3.2.2.5 and Session Management section 2
    idToken: Option[IdToken] = None,
    sessionState: Option[SessionState] = None,
    // RFC 6749 section 4.1.2.1
    error: Option[ErrorCode] = None,
    errorDescription: Option[ErrorDescription] = None,
    errorUri: Option[ErrorUri] = None
) derives CanEqual

object AuthorizationResponseClaims {
  given JsonValueCodec[AuthorizationResponseClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
