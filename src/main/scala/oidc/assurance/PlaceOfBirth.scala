package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

/** A `place_of_birth` (Claims Registration section 4.1). `country` can be a country that no longer exists, so it is
  * plain text.
  */
final case class PlaceOfBirth(
    country: Option[String] = None,
    region: Option[String] = None,
    locality: Option[String] = None
) derives CanEqual

object PlaceOfBirth {
  given JsonValueCodec[PlaceOfBirth] = JsonCodecMaker.make(JsonCodecs.config)
}
