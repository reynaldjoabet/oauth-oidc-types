package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** How a credential looks in one language (section 12.2.4).
  *
  * @param backgroundColor
  *   shown while there is no `backgroundImage`
  */
final case class CredentialDisplay(
    name: DisplayText,
    locale: Option[LanguageTag] = None,
    logo: Option[Image] = None,
    description: Option[DisplayText] = None,
    backgroundColor: Option[CssColor] = None,
    backgroundImage: Option[Image] = None,
    textColor: Option[CssColor] = None
) derives CanEqual

object CredentialDisplay {
  given JsonValueCodec[CredentialDisplay] = JsonCodecMaker.make(JsonCodecs.config)
}
