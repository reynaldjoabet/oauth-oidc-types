package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The name and logo of an issuer in one language (section 12.2.4). */
final case class IssuerDisplay(
    name: Option[DisplayText] = None,
    locale: Option[LanguageTag] = None,
    logo: Option[Image] = None
) derives CanEqual

object IssuerDisplay {
  given JsonValueCodec[IssuerDisplay] = JsonCodecMaker.make(JsonCodecs.config)
}
