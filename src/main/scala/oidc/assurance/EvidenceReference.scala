package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** An `evidence_ref` (section 5.4.2).
  *
  * @param checkId
  *   the one of a [[CheckDetail]] of the evidence
  */
final case class EvidenceReference(checkId: AssuranceIdentifier, evidenceMetadata: Option[EvidenceMetadata] = None)
    derives CanEqual

object EvidenceReference {
  given JsonValueCodec[EvidenceReference] = JsonCodecMaker.make(JsonCodecs.config)
}
