package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.KeyId

/** When a [[HistoricalKey]] was used (section 8.7.2).
  *
  * @param exp
  *   the end. For a revoked key, `revoked` says when it stopped being valid
  */
final case class HistoricalKeyUse(
    kid: KeyId,
    exp: Instant,
    iat: Option[Instant] = None,
    nbf: Option[Instant] = None,
    revoked: Option[KeyRevocation] = None
) derives CanEqual

object HistoricalKeyUse {
  given JsonValueCodec[HistoricalKeyUse] = JsonCodecMaker.make(JsonCodecs.config)
}
