package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** What a wallet sends to the deferred credential endpoint (section 9.1). The answer is a [[CredentialResponse]].
  *
  * @param credentialResponseEncryption
  *   replaces the one of the first request. When it is missing, the answer is not encrypted
  */
final case class DeferredCredentialRequest(
    transactionId: TransactionId,
    credentialResponseEncryption: Option[CredentialResponseEncryption] = None
) derives CanEqual

object DeferredCredentialRequest {
  given JsonValueCodec[DeferredCredentialRequest] = JsonCodecMaker.make(JsonCodecs.config)
}
