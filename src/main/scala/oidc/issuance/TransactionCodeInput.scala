package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** What the wallet shows when it asks for the [[TransactionCode]] (section 4.1.1). */
final case class TransactionCodeInput(
    inputMode: Option[InputMode] = None,
    length: Option[TransactionCodeLength] = None,
    description: Option[TransactionCodeDescription] = None
) derives CanEqual

object TransactionCodeInput {
  given JsonValueCodec[TransactionCodeInput] = JsonCodecMaker.make(JsonCodecs.config)
}
