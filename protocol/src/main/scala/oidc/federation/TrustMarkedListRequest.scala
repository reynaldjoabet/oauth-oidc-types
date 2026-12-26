package oidc.federation

import oauth.*

// OpenID Federation 1.0.

/** Asks who has a trust mark (section 8.5.1). The answer is a `List[EntityId]` in JSON.
  *
  * @param sub
  *   only this entity
  */
final case class TrustMarkedListRequest(trustMarkType: TrustMarkType, sub: Option[EntityId] = None) derives CanEqual

object TrustMarkedListRequest {
  given FormCodec[TrustMarkedListRequest] = FormCodec.derived
}
