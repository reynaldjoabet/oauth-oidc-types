package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `attestation` of a vouch (section 5.4.4.4): what the voucher signed.
  *
  * @param detailType
  *   the kind of attestation, such as `written_attestation`
  */
final case class VouchAttestation(
    @named("type") detailType: AssuranceIdentifier,
    referenceNumber: Option[String] = None,
    dateOfIssuance: Option[EvidenceDate] = None,
    dateOfExpiry: Option[EvidenceDate] = None,
    voucher: Option[Voucher] = None
) derives CanEqual

object VouchAttestation {
  given JsonValueCodec[VouchAttestation] = JsonCodecMaker.make(JsonCodecs.config)
}
