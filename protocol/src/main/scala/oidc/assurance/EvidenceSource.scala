package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `issuer` of a document or the `source` of a record (sections 5.4.4.2 and 5.4.4.3): its name, and the members of
  * an [[oidc.Address]].
  *
  * @param jurisdiction
  *   the region that it is responsible for
  */
final case class EvidenceSource(
    name: Option[String] = None,
    formatted: Option[String] = None,
    streetAddress: Option[String] = None,
    locality: Option[String] = None,
    region: Option[String] = None,
    postalCode: Option[String] = None,
    country: Option[String] = None,
    countryCode: Option[CountryCode] = None,
    jurisdiction: Option[String] = None
) derives CanEqual

object EvidenceSource {
  given JsonValueCodec[EvidenceSource] = JsonCodecMaker.make(JsonCodecs.config)
}
