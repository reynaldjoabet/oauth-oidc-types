package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `record` of an electronic record (section 5.4.4.3). */
final case class RecordDetails(
    @named("type") detailType: AssuranceIdentifier,
    createdAt: Option[EvidenceTime] = None,
    dateOfExpiry: Option[EvidenceDate] = None,
    source: Option[EvidenceSource] = None
) derives CanEqual

object RecordDetails {
  given JsonValueCodec[RecordDetails] = JsonCodecMaker.make(JsonCodecs.config)
}
