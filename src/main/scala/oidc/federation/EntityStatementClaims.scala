package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.ClaimName
import oidc.federation.FederationKeys.given

/** The claims of an entity statement (section 3.1). Its `typ` header is [[oauth.jose.JwtType.EntityStatement]], or
  * [[oauth.jose.JwtType.ExplicitRegistrationResponse]] for the answer to an explicit registration.
  *
  * @param iss
  *   who says it. In an entity configuration, `iss` and `sub` are the same
  * @param sub
  *   about whom
  * @param jwks
  *   the keys with which `sub` signs its own statements. Not those of its other protocols. Required, except in the
  *   answer to an explicit registration
  * @param metadata
  *   in a statement about another entity, it replaces members of that entity's own metadata
  * @param crit
  *   the claims that are not of this specification and that the reader must understand. Otherwise the statement is not
  *   valid. Those that this class does not have are skipped, so check the list
  * @param authorityHints
  *   the entities directly above this one. Missing for a trust anchor with none
  * @param trustAnchorHints
  *   the trust anchors that this entity trusts
  * @param trustMarkIssuers
  *   from a trust anchor: who may issue each type of trust mark. Anyone, if the list is empty
  * @param trustMarkOwners
  *   from a trust anchor: the types of trust marks that someone else than their issuer owns
  * @param metadataPolicyCrit
  *   the operators that are not of this specification and that the reader must understand
  * @param sourceEndpoint
  *   the fetch endpoint where this statement can be had again
  * @param aud
  *   only for an explicit registration: the server in the request, and the client in the answer
  * @param trustAnchor
  *   only in the answer to an explicit registration: the trust anchor that the server chose
  */
final case class EntityStatementClaims(
    iss: EntityId,
    sub: EntityId,
    iat: Instant,
    exp: Instant,
    jwks: Option[JsonObject] = None,
    metadata: Option[EntityMetadata] = None,
    crit: Option[NonEmptyList[ClaimName]] = None,
    // Only in an entity configuration
    authorityHints: Option[NonEmptyList[EntityId]] = None,
    trustAnchorHints: Option[NonEmptyList[EntityId]] = None,
    trustMarks: Option[List[TrustMarkEntry]] = None,
    trustMarkIssuers: Option[Map[TrustMarkType, List[EntityId]]] = None,
    trustMarkOwners: Option[Map[TrustMarkType, TrustMarkOwner]] = None,
    // Only in a statement about another entity
    constraints: Option[Constraints] = None,
    metadataPolicy: Option[MetadataPolicy] = None,
    metadataPolicyCrit: Option[NonEmptyList[PolicyOperator]] = None,
    sourceEndpoint: Option[HttpsUrl] = None,
    // Only in an explicit registration
    aud: Option[EntityId] = None,
    trustAnchor: Option[EntityId] = None
) derives CanEqual {

  /** Whether the entity says this about itself. */
  def isEntityConfiguration: Boolean = iss == sub
}

object EntityStatementClaims {
  given JsonValueCodec[EntityStatementClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
