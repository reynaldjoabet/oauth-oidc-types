package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** One of the `assurance_details` (section 5.4.2): what one part of the process achieved, and with which evidence. */
final case class AssuranceDetail(
    assuranceType: Option[AssuranceIdentifier] = None,
    assuranceClassification: Option[AssuranceIdentifier] = None,
    evidenceRef: Option[NonEmptyList[EvidenceReference]] = None
) derives CanEqual

object AssuranceDetail {
  given JsonValueCodec[AssuranceDetail] = JsonCodecMaker.make(JsonCodecs.config)
}
