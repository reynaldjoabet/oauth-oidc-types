package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.SignedJwt
import oidc.federation.FederationKeys.given

/** The claims of the answer of a resolve endpoint (section 8.3.2): the metadata of an entity after all policies. Its
  * `typ` header is [[oauth.jose.JwtType.ResolveResponse]].
  *
  * @param iss
  *   who resolved it, and has to be trusted for it
  * @param sub
  *   the entity
  * @param exp
  *   the earliest `exp` in the trust chain, or before
  * @param trustChain
  *   the statements that were used, from the entity to the trust anchor
  * @param trustMarks
  *   only those that were found valid
  */
final case class ResolveResponseClaims(
    iss: EntityId,
    sub: EntityId,
    iat: Instant,
    exp: Instant,
    metadata: EntityMetadata,
    trustChain: List[SignedJwt],
    trustMarks: Option[List[TrustMarkEntry]] = None,
    aud: Option[EntityId] = None
) derives CanEqual

object ResolveResponseClaims {
  given JsonValueCodec[ResolveResponseClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
