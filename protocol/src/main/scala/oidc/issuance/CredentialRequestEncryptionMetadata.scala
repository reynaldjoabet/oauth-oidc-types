package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.*

/** How requests to an issuer can be encrypted (section 12.2.4).
  *
  * @param jwks
  *   the public keys of the issuer. Each has a `kid`
  * @param encryptionRequired
  *   whether the issuer refuses requests that are not encrypted
  * @param zipValuesSupported
  *   when it is missing, requests must not be compressed
  */
final case class CredentialRequestEncryptionMetadata(
    jwks: JsonObject,
    encValuesSupported: NonEmptyList[JweEncryption],
    encryptionRequired: Boolean,
    zipValuesSupported: Option[NonEmptyList[JweCompression]] = None
) derives CanEqual

object CredentialRequestEncryptionMetadata {
  given JsonValueCodec[CredentialRequestEncryptionMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
