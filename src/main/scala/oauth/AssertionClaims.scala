package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.jose.*
import oauth.JsonCodecs.given

/** The claims of a JWT that authenticates a client or is an authorization grant (RFC 7523 section 3). For client
  * authentication, `iss` and `sub` are both the client id.
  */
final case class AssertionClaims(
    iss: TokenIssuer,
    sub: Subject,
    aud: Audience,
    exp: Instant,
    nbf: Option[Instant] = None,
    iat: Option[Instant] = None,
    jti: Option[JwtId] = None
) derives CanEqual

object AssertionClaims {
  given JsonValueCodec[AssertionClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
