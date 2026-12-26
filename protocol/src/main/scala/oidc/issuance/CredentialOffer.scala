package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** An offer of credentials (section 4.1.1), in `credential_offer`, or at the URL in `credential_offer_uri`. Anyone can
  * send one, so a wallet must not trust what is in it before it knows the issuer.
  *
  * @param credentialConfigurationIds
  *   names from the metadata of the issuer
  * @param grants
  *   how to get the access token. When it is missing, the metadata of the server says it
  */
final case class CredentialOffer(
    credentialIssuer: Issuer,
    credentialConfigurationIds: NonEmptyList[CredentialConfigurationId],
    grants: Option[CredentialOfferGrants] = None
) derives CanEqual

object CredentialOffer {

  /** The start of a link that opens a wallet (section 4.1). */
  inline val Scheme = "openid-credential-offer://"

  given JsonValueCodec[CredentialOffer] = JsonCodecMaker.make(JsonCodecs.config)
}
