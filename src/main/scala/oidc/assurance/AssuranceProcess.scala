package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** An `assurance_process` (section 5.4.2): the policy and the procedure that were followed. */
final case class AssuranceProcess(
    policy: Option[AssuranceIdentifier] = None,
    procedure: Option[AssuranceIdentifier] = None,
    assuranceDetails: Option[NonEmptyList[AssuranceDetail]] = None
) derives CanEqual

object AssuranceProcess {
  given JsonValueCodec[AssuranceProcess] = JsonCodecMaker.make(JsonCodecs.config)
}
