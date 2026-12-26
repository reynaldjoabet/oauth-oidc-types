package oidc.issuance

import oauth.*

// OpenID for Verifiable Credential Issuance 1.0.

/** An authorization request for credentials (section 5.1). The credentials are in the `authorizationDetails` or the
  * `scope` of the OAuth request.
  *
  * @param issuerState
  *   the one of the [[CredentialOffer]]. The issuer must not trust it, because anybody could have made the offer
  */
final case class CredentialAuthorizationRequest(
    oauthRequest: AuthorizationRequest,
    issuerState: Option[IssuerState] = None
) derives CanEqual

object CredentialAuthorizationRequest {
  given FormCodec[CredentialAuthorizationRequest] = FormCodec.derived
}
