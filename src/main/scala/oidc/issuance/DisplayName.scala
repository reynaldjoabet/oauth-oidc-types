package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** A name for people, in one language (section 12.2.4 and appendix B.2). When `locale` is missing, it is for all. */
final case class DisplayName(name: Option[DisplayText] = None, locale: Option[LanguageTag] = None) derives CanEqual

object DisplayName {
  given JsonValueCodec[DisplayName] = JsonCodecMaker.make(JsonCodecs.config)
}
