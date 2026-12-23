package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

// OpenID Connect Core 1.0.

/** An `address` (section 5.1.1). `formatted` and `streetAddress` may have several lines. */
final case class Address(
    formatted: Option[String] = None,
    streetAddress: Option[String] = None,
    locality: Option[String] = None,
    region: Option[String] = None,
    postalCode: Option[String] = None,
    country: Option[String] = None
) derives CanEqual

object Address {
  given JsonValueCodec[Address] = JsonCodecMaker.make(JsonCodecs.config)
}
