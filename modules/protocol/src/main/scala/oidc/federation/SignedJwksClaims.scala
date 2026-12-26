package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** The claims of the JWT at a `signed_jwks_uri` (section 5.2.1): the public keys of an entity for its other protocols.
  * It is signed with one of the keys of its statements. Its `typ` header is [[oauth.jose.JwtType.JwkSet]].
  *
  * @param keys
  *   the public keys, as JSON Web Keys
  * @param sub
  *   the entity whose keys these are, usually the same as `iss`
  */
final case class SignedJwksClaims(
    keys: List[JsonObject],
    iss: EntityId,
    sub: EntityId,
    iat: Option[Instant] = None,
    exp: Option[Instant] = None
) derives CanEqual

object SignedJwksClaims {
  given JsonValueCodec[SignedJwksClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
