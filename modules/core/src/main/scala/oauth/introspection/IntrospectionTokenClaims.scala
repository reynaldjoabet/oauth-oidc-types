package oauth.introspection

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.jose.*
import oauth.JsonCodecs.given
import oauth.*

/** The claims of an introspection response that is a signed JWT (RFC 9701 section 5). Its `typ` header is
  * [[oauth.jose.JwtType.TokenIntrospection]]. It is not an access token, and must not be accepted as one.
  *
  * @param iss
  *   the authorization server
  * @param aud
  *   the API that asked. It checks that it is the one meant
  * @param iat
  *   when this answer was made, and not the token it is about
  * @param tokenIntrospection
  *   what the server knows about the token
  */
final case class IntrospectionTokenClaims(
    iss: Issuer,
    aud: Audience,
    iat: Instant,
    tokenIntrospection: IntrospectionResponse
) derives CanEqual

object IntrospectionTokenClaims {
  given JsonValueCodec[IntrospectionTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
