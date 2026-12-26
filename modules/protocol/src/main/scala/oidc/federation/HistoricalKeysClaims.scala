package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** The claims of the answer of a historical keys endpoint (section 8.7.2): keys that an entity no longer uses, to check
  * old statements with. Its `typ` header is [[oauth.jose.JwtType.JwkSet]].
  */
final case class HistoricalKeysClaims(iss: EntityId, iat: Instant, keys: List[HistoricalKey]) derives CanEqual

object HistoricalKeysClaims {
  given JsonValueCodec[HistoricalKeysClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
