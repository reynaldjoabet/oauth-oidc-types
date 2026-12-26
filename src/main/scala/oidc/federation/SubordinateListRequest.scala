package oidc.federation

import oauth.*

// OpenID Federation 1.0.

/** Asks an entity which ones are directly below it (section 8.2.1). The answer is a `List[EntityId]` in JSON.
  *
  * @param entityType
  *   only those that have all of these types
  * @param trustMarked
  *   with true, only those that have a trust mark
  * @param trustMarkType
  *   only those that have this trust mark
  * @param intermediate
  *   with true, only those that have others below them
  */
final case class SubordinateListRequest(
    entityType: List[EntityType] = Nil,
    trustMarked: Option[Boolean] = None,
    trustMarkType: Option[TrustMarkType] = None,
    intermediate: Option[Boolean] = None
) derives CanEqual

object SubordinateListRequest {
  given FormCodec[SubordinateListRequest] = FormCodec.derived
}
