package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oidc.Birthdate

/** Who vouches (section 5.4.4.4), with the members of an [[oidc.Address]]. */
final case class Voucher(
    name: Option[String] = None,
    birthdate: Option[Birthdate] = None,
    formatted: Option[String] = None,
    streetAddress: Option[String] = None,
    locality: Option[String] = None,
    region: Option[String] = None,
    postalCode: Option[String] = None,
    country: Option[String] = None,
    countryCode: Option[CountryCode] = None,
    occupation: Option[String] = None,
    organization: Option[String] = None
) derives CanEqual

object Voucher {
  given JsonValueCodec[Voucher] = JsonCodecMaker.make(JsonCodecs.config)
}
