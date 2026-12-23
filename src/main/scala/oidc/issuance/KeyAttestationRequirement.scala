package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** The `key_attestations_required` (section 12.2.4): the values that the issuer accepts in the
  * [[KeyAttestationClaims]]. A missing one means that there is no such rule.
  */
final case class KeyAttestationRequirement(
    keyStorage: Option[NonEmptyList[AttackResistance]] = None,
    userAuthentication: Option[NonEmptyList[AttackResistance]] = None
) derives CanEqual

object KeyAttestationRequirement {
  given JsonValueCodec[KeyAttestationRequirement] = JsonCodecMaker.make(JsonCodecs.config)
}
