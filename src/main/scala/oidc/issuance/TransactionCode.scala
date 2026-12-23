package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `tx_code` of an offer (section 4.1.1): what the wallet shows when it asks for the [[TransactionCodeValue]]. */
final case class TransactionCode(
    inputMode: Option[InputMode] = None,
    length: Option[TransactionCodeLength] = None,
    description: Option[TransactionCodeDescription] = None
) derives CanEqual

object TransactionCode {
  given JsonValueCodec[TransactionCode] = JsonCodecMaker.make(JsonCodecs.config)
}
