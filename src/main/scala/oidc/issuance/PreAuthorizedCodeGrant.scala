package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** An offer to a user who was already checked (section 4.1.1).
  *
  * @param txCode
  *   when it is there, even with nothing in it, the token request needs a [[TransactionCodeValue]]
  * @param authorizationServer
  *   which one to use, if the issuer has several
  */
final case class PreAuthorizedCodeGrant(
    @named("pre-authorized_code") preAuthorizedCode: PreAuthorizedCode,
    txCode: Option[TransactionCode] = None,
    authorizationServer: Option[Issuer] = None
) derives CanEqual

object PreAuthorizedCodeGrant {
  given JsonValueCodec[PreAuthorizedCodeGrant] = JsonCodecMaker.make(JsonCodecs.config)
}
