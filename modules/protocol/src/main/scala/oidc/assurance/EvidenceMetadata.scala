package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** An `evidence_metadata` (section 5.4.2): how good the evidence is, in the terms of the trust framework. */
final case class EvidenceMetadata(evidenceClassification: Option[AssuranceIdentifier] = None) derives CanEqual

object EvidenceMetadata {
  given JsonValueCodec[EvidenceMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
