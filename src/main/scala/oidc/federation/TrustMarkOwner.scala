package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** One of the `trust_mark_owners` (section 3.1.2): who owns a type of trust mark, and with which keys that entity signs
  * the [[TrustMarkDelegationClaims]].
  */
final case class TrustMarkOwner(sub: EntityId, jwks: JsonObject) derives CanEqual

object TrustMarkOwner {
  given JsonValueCodec[TrustMarkOwner] = JsonCodecMaker.make(JsonCodecs.config)
}
