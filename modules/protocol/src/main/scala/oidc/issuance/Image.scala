package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** A `logo` or `background_image` (section 12.2.4). A `background_image` has no `altText`. */
final case class Image(uri: ImageUri, altText: Option[String] = None) derives CanEqual

object Image {
  given JsonValueCodec[Image] = JsonCodecMaker.make(JsonCodecs.config)
}
