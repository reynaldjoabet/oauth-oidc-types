package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

/** One of the `credentials` of a response (section 8.3): a text or a JSON object, depending on its format. It is
  * printed with its value, which says a lot about a person, so keep it out of logs.
  */
final case class IssuedCredential(credential: JsonValue) derives CanEqual

object IssuedCredential {
  given JsonValueCodec[IssuedCredential] = JsonCodecMaker.make(JsonCodecs.config)
}
