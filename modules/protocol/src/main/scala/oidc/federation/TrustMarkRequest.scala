package oidc.federation

import oauth.*

// OpenID Federation 1.0.

/** Asks for the trust mark of an entity (section 8.6.1). The answer is a JWT with [[TrustMarkClaims]]. */
final case class TrustMarkRequest(trustMarkType: TrustMarkType, sub: EntityId) derives CanEqual

object TrustMarkRequest {
  given FormCodec[TrustMarkRequest] = FormCodec.derived
}
