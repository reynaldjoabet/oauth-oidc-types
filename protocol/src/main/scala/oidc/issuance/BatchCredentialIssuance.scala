package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `batch_credential_issuance` of an issuer (section 12.2.4). */
final case class BatchCredentialIssuance(batchSize: BatchSize) derives CanEqual

object BatchCredentialIssuance {
  given JsonValueCodec[BatchCredentialIssuance] = JsonCodecMaker.make(JsonCodecs.config)
}
