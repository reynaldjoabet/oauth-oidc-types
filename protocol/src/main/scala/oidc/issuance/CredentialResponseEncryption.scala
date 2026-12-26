package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.jose.*

/** The `credential_response_encryption` of a request (section 8.2): how the wallet wants the answer.
  *
  * @param jwk
  *   the public key to encrypt with. Its `alg` is the one to use
  * @param zip
  *   when it is missing, the answer is not compressed
  */
final case class CredentialResponseEncryption(jwk: JsonObject, enc: JweEncryption, zip: Option[JweCompression] = None)
    derives CanEqual

object CredentialResponseEncryption {
  given JsonValueCodec[CredentialResponseEncryption] = JsonCodecMaker.make(JsonCodecs.config)
}
