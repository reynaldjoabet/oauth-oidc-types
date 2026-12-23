package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*
import oauth.JsonCodecs.given

/** What an issuer accepts for one [[ProofType]] (section 12.2.4).
  *
  * @param proofSigningAlgValuesSupported
  *   names of algorithms. What they are, and whether they are text, depends on the type
  * @param keyAttestationsRequired
  *   when it is there, even with nothing in it, the wallet has to send a [[KeyAttestation]]
  */
final case class ProofTypeSupport(
    proofSigningAlgValuesSupported: NonEmptyList[JsonValue],
    keyAttestationsRequired: Option[KeyAttestationRequirement] = None
) derives CanEqual

object ProofTypeSupport {
  given JsonValueCodec[ProofTypeSupport] = JsonCodecMaker.make(JsonCodecs.config)
}
