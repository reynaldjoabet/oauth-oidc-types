package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** An offer to a user who was already checked (section 4.1.1).
  *
  * @param txCode
  *   when it is there, even with nothing in it, the token request needs a [[TransactionCode]]
  * @param authorizationServer
  *   which one to use, if the issuer has several
  */
final case class OfferedPreAuthorizedCode(
    @named("pre-authorized_code") preAuthorizedCode: PreAuthorizedCode,
    txCode: Option[TransactionCodeInput] = None,
    authorizationServer: Option[Issuer] = None
) derives CanEqual

object OfferedPreAuthorizedCode {
  given JsonValueCodec[OfferedPreAuthorizedCode] = JsonCodecMaker.make(JsonCodecs.config)
}
