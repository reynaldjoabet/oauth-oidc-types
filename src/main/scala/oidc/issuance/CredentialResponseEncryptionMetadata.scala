package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.*

/** How an issuer can encrypt its responses (section 12.2.4).
  *
  * @param encryptionRequired
  *   whether every request must ask for encryption
  * @param zipValuesSupported
  *   when it is missing, responses are not compressed
  */
final case class CredentialResponseEncryptionMetadata(
    algValuesSupported: NonEmptyList[JweAlgorithm],
    encValuesSupported: NonEmptyList[JweEncryption],
    encryptionRequired: Boolean,
    zipValuesSupported: Option[NonEmptyList[JweCompression]] = None
) derives CanEqual

object CredentialResponseEncryptionMetadata {
  given JsonValueCodec[CredentialResponseEncryptionMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
