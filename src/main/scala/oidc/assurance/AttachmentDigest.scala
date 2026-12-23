package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `digest` of an external attachment (OpenID Attachments section 4.2).
  *
  * @param alg
  *   such as `sha-256`
  * @param value
  *   the hash of the bytes of the file
  */
final case class AttachmentDigest(alg: AssuranceIdentifier, value: Base64) derives CanEqual

object AttachmentDigest {
  given JsonValueCodec[AttachmentDigest] = JsonCodecMaker.make(JsonCodecs.config)
}
