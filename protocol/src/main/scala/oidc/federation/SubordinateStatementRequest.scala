package oidc.federation

import oauth.*

// OpenID Federation 1.0.

/** Asks an entity for its statement about one below it (section 8.1.1), at the fetch endpoint. The answer is a JWT with
  * [[EntityStatementClaims]].
  */
final case class SubordinateStatementRequest(sub: EntityId) derives CanEqual

object SubordinateStatementRequest {
  given FormCodec[SubordinateStatementRequest] = FormCodec.derived
}
