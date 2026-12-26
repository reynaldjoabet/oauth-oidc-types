package oidc.federation

import oauth.*
import oauth.jose.SignedJwt

// OpenID Federation 1.0.

/** Asks whether a trust mark is still valid (section 8.4.1). The answer is a JWT with [[TrustMarkStatusClaims]]. */
final case class TrustMarkStatusRequest(trustMark: SignedJwt) derives CanEqual

object TrustMarkStatusRequest {
  given FormCodec[TrustMarkStatusRequest] = FormCodec.derived
}
