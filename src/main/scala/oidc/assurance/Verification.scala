package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** How the claims were checked (section 5.4.2). The server returns only what was asked for.
  *
  * @param assuranceLevel
  *   how sure the result is, in the terms of the trust framework
  * @param assuranceProcess
  *   how the evidence led to that level
  * @param time
  *   when the person was checked
  * @param verificationProcess
  *   a number for the check at the provider, for later questions
  */
final case class Verification(
    trustFramework: TrustFramework,
    assuranceLevel: Option[AssuranceIdentifier] = None,
    assuranceProcess: Option[AssuranceProcess] = None,
    time: Option[EvidenceTime] = None,
    verificationProcess: Option[String] = None,
    evidence: Option[List[Evidence]] = None
) derives CanEqual

object Verification {
  given JsonValueCodec[Verification] = JsonCodecMaker.make(JsonCodecs.config)
}
