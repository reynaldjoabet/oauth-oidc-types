package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** The claims of a [[KeyAttestation]] (appendix D.1). Its `typ` header is [[oauth.jose.JwtType.KeyAttestation]].
  *
  * @param attestedKeys
  *   the public keys, as JSON Web Keys
  * @param exp
  *   also the end of the keys. Required in the header of a [[CredentialRequestProof]]
  * @param keyStorage
  *   how well the place that holds the keys is protected
  * @param userAuthentication
  *   how well the way is protected in which the user unlocks them
  * @param certification
  *   a page about the certification of that place
  * @param nonce
  *   required if the issuer has a nonce endpoint
  * @param status
  *   how to find out whether the attestation was revoked, such as a Token Status List
  */
final case class KeyAttestationClaims(
    iat: Instant,
    attestedKeys: NonEmptyList[JsonObject],
    exp: Option[Instant] = None,
    keyStorage: Option[NonEmptyList[AttackResistance]] = None,
    userAuthentication: Option[NonEmptyList[AttackResistance]] = None,
    certification: Option[WebUrl] = None,
    nonce: Option[CredentialNonce] = None,
    status: Option[JsonObject] = None
) derives CanEqual

object KeyAttestationClaims {
  given JsonValueCodec[KeyAttestationClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
