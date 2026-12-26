package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.jose.*
import oauth.JsonCodecs.given

/** The claims of an access token that is a JWT (RFC 9068 section 2.2). Its `typ` header is
  * [[oauth.jose.JwtType.AccessToken]].
  *
  * @param aud
  *   the APIs that the token is for. Each checks that it is one of them
  * @param sub
  *   the user, or the client if no user is involved
  * @param jti
  *   names this token
  * @param authTime
  *   when the user signed in. With `acr` and `amr`, it stays the same in tokens that are refreshed or exchanged
  * @param cnf
  *   the key the token is bound to. The API checks that the sender has it
  * @param act
  *   who acts for the subject
  * @param authorizationDetails
  *   what the token allows in detail
  * @param groups
  *   the groups the user belongs to. For this and the next two, an item is a text or an object with members such as
  *   `value` and `display` (RFC 7643 sections 2.4 and 4.1.2)
  * @param roles
  *   who the user is, such as "Student". The names are up to the server
  * @param entitlements
  *   what the user has a right to. The names are up to the server
  */
final case class AccessTokenClaims(
    iss: Issuer,
    exp: Instant,
    aud: Audience,
    sub: Subject,
    clientId: ClientId,
    iat: Instant,
    jti: JwtId,
    scope: Option[Scope] = None,
    authTime: Option[Instant] = None,
    acr: Option[Acr] = None,
    amr: Option[List[Amr]] = None,
    cnf: Option[Confirmation] = None,
    act: Option[Actor] = None,
    authorizationDetails: Option[List[AuthorizationDetail]] = None,
    // Section 2.2.3.1
    groups: Option[List[JsonValue]] = None,
    roles: Option[List[JsonValue]] = None,
    entitlements: Option[List[JsonValue]] = None
) derives CanEqual

object AccessTokenClaims {
  given JsonValueCodec[AccessTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
