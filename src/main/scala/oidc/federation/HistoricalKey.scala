package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import java.nio.charset.StandardCharsets.UTF_8
import oauth.*

/** A key that is no longer used (section 8.7.2): the whole public key as JSON, and the members about its use. */
final case class HistoricalKey private (use: HistoricalKeyUse, jwk: JsonObject) derives CanEqual

object HistoricalKey {

  /** Refuses a key without a `kid` or an `exp`. */
  def either(jwk: JsonObject): Either[String, HistoricalKey] =
    JsonDocument.readNested[HistoricalKeyUse](jwk.json.getBytes(UTF_8)).map(new HistoricalKey(_, jwk))

  given JsonValueCodec[HistoricalKey] = JsonCodecs.checked[JsonObject, HistoricalKey](either)(_.jwk)
}
