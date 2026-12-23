package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.jose.*
import oauth.JsonCodecs.given

/** The claims of a JWT that authenticates a client or is an authorization grant (RFC 7523 section 3). For client
  * authentication, `iss` and `sub` are both the client id.
  *
  * RFC 10070 section 4 made the rule for `aud` stricter, because a JWT meant for one server could be used at another.
  * This class does not check it.
  *
  * @param aud
  *   for client authentication, only the issuer identifier of the authorization server. The server must refuse any
  *   other value, more than one, and the URL of its token endpoint. For an authorization grant, that URL is still
  *   allowed. The `typ` of a JWT for client authentication should be [[oauth.jose.JwtType.ClientAuthentication]], but a
  *   server should not refuse one without it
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
