package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** One of the `check_details` (section 5.4.4.2): how a piece of evidence was checked.
  *
  * @param organization
  *   who checked it
  * @param checkId
  *   names this check, for an [[EvidenceReference]]
  */
final case class CheckDetail(
    checkMethod: AssuranceIdentifier,
    organization: Option[String] = None,
    checkId: Option[AssuranceIdentifier] = None,
    time: Option[EvidenceTime] = None
) derives CanEqual

object CheckDetail {
  given JsonValueCodec[CheckDetail] = JsonCodecMaker.make(JsonCodecs.config)
}
