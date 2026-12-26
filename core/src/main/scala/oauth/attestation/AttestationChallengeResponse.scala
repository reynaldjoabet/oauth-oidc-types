package oauth.attestation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The answer of the challenge endpoint (section 6.3). With DPoP, its `DPoP-Nonce` header has a new nonce as well.
  *
  * @param attestationChallenge
  *   missing when the endpoint is only used for something else
  */
final case class AttestationChallengeResponse(attestationChallenge: Option[AttestationChallenge] = None)
    derives CanEqual

object AttestationChallengeResponse {
  given JsonValueCodec[AttestationChallengeResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
