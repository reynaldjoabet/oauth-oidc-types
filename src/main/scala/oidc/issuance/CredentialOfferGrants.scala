package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

/** The `grants` of a [[CredentialOffer]] (section 4.1.1), by the names of their grant types. */
final case class CredentialOfferGrants(
    authorizationCode: Option[AuthorizationCodeGrant] = None,
    @named("urn:ietf:params:oauth:grant-type:pre-authorized_code")
    preAuthorizedCode: Option[PreAuthorizedCodeGrant] = None
) derives CanEqual

object CredentialOfferGrants {
  given JsonValueCodec[CredentialOfferGrants] = JsonCodecMaker.make(JsonCodecs.config)
}
