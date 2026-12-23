package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import JsonCodecs.given

/** The claims of an access token that is a JWT (RFC 9068 section 2.2). Its `typ` header is
  * [[AccessTokenClaims.TokenHeaderType]].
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
    authorizationDetails: Option[List[AuthorizationDetail]] = None
) derives CanEqual

object AccessTokenClaims {
  given JsonValueCodec[AccessTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)

  val TokenHeaderType: String = "at+jwt"
}
