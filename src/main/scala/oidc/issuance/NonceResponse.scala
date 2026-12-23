package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The answer of the nonce endpoint (section 7.2). */
final case class NonceResponse(cNonce: CredentialNonce) derives CanEqual

object NonceResponse {
  given JsonValueCodec[NonceResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
