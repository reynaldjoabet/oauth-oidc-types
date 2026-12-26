package oidc.issuance

import oauth.*

// OpenID for Verifiable Credential Issuance 1.0.

/** Sends an offer to a wallet (section 4.1): the query of a link or QR code that starts with
  * [[CredentialOffer.Scheme]], or of the `credential_offer_endpoint` of the wallet.
  */
enum CredentialOfferRequest derives CanEqual {

  /** The offer itself. */
  case ByValue(credentialOffer: CredentialOffer)

  /** Where the offer is, as JSON. */
  case ByReference(credentialOfferUri: HttpsUrl)
}

object CredentialOfferRequest {
  private given FormValue[CredentialOffer] = FormValue.json

  private val byValue: FormCodec[ByValue]         = FormCodec.derived
  private val byReference: FormCodec[ByReference] = FormCodec.derived

  given FormCodec[CredentialOfferRequest] =
    FormCodec[CredentialOfferRequest](byValue.names ++ byReference.names) { parameters =>
      (
        parameters.contains(ParameterName.CredentialOffer),
        parameters.contains(ParameterName.CredentialOfferUri)
      ) match {
        case (true, false) => byValue.read(parameters)
        case (false, true) => byReference.read(parameters)
        case _             => Left("Should have either credential_offer or credential_offer_uri")
      }
    } {
      case sent: ByValue     => byValue.write(sent)
      case sent: ByReference => byReference.write(sent)
    }
}
