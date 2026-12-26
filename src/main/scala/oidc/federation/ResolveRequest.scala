package oidc.federation

import oauth.*

// OpenID Federation 1.0.

/** Asks for the metadata of an entity after all policies (section 8.3.1). The answer is a JWT with
  * [[ResolveResponseClaims]].
  *
  * @param trustAnchor
  *   the server may use any of these
  * @param entityType
  *   only the metadata of these types. When it is empty, of all
  */
final case class ResolveRequest(
    sub: EntityId,
    trustAnchor: List[EntityId],
    entityType: List[EntityType] = Nil
) derives CanEqual

object ResolveRequest {
  given FormCodec[ResolveRequest] = FormCodec.derived[ResolveRequest].checked { parameters =>
    Either.cond(parameters.contains(ParameterName.TrustAnchor), (), "trust_anchor: Is missing")
  }
}
