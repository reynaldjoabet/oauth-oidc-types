package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.jose.SignedJwt

/** One of the `trust_marks` of an entity (section 3.1.2).
  *
  * @param trustMarkType
  *   must be the one in the JWT
  * @param trustMark
  *   the JWT, whose claims are [[TrustMarkClaims]]
  */
final case class TrustMarkEntry(trustMarkType: TrustMarkType, trustMark: SignedJwt) derives CanEqual

object TrustMarkEntry {
  given JsonValueCodec[TrustMarkEntry] = JsonCodecMaker.make(JsonCodecs.config)
}
