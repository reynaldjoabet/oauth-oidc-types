package oauth.attestation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.Confirmation

/** The claims of a [[ClientAttestation]] (section 4). Its `typ` header is [[oauth.jose.JwtType.ClientAttestation]].
  *
  * A wallet attestation (OpenID for Verifiable Credential Issuance appendix E) is one as well, with claims of its own.
  *
  * @param sub
  *   the client id
  * @param cnf
  *   the key of this copy of the app, as a `jwk`
  * @param iat
  *   required by the draft. The example of a wallet attestation, which is older, has none
  * @param status
  *   how to find out whether the attestation was revoked, such as a Token Status List
  */
final case class ClientAttestationClaims(
    sub: ClientId,
    exp: Instant,
    cnf: Confirmation,
    iat: Option[Instant] = None,
    iss: Option[ResourceUri] = None,
    nbf: Option[Instant] = None,
    // OpenID for Verifiable Credential Issuance appendix E
    walletName: Option[DisplayText] = None,
    walletLink: Option[WebUrl] = None,
    status: Option[JsonObject] = None
) derives CanEqual

object ClientAttestationClaims {
  given JsonValueCodec[ClientAttestationClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
