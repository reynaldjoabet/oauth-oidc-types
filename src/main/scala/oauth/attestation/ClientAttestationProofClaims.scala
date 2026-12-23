package oauth.attestation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.JwtId

/** The claims of a [[ClientAttestationProof]] (section 5.1). Its `typ` header is
  * [[oauth.jose.JwtType.ClientAttestationProof]].
  *
  * @param aud
  *   the one receiver: the issuer identifier of the server, or the `resource` of the API
  * @param jti
  *   names this proof, so that a server can refuse to take it twice
  * @param challenge
  *   required when the server gave one
  */
final case class ClientAttestationProofClaims(
    aud: ResourceUri,
    jti: JwtId,
    iat: Instant,
    challenge: Option[AttestationChallenge] = None
) derives CanEqual

object ClientAttestationProofClaims {
  given JsonValueCodec[ClientAttestationProofClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
