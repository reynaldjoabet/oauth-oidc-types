package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `batch_credential_issuance` of an issuer (section 12.2.4). */
final case class BatchIssuance(batchSize: BatchSize) derives CanEqual

object BatchIssuance {
  given JsonValueCodec[BatchIssuance] = JsonCodecMaker.make(JsonCodecs.config)
}
