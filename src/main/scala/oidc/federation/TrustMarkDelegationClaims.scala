package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** The claims of a trust mark delegation (section 7.2.1): the owner of a type of trust mark lets someone else issue it.
  * Its `typ` header is [[oauth.jose.JwtType.TrustMarkDelegation]].
  *
  * @param iss
  *   the owner
  * @param sub
  *   who may issue the mark
  * @param exp
  *   when it is missing, the delegation does not expire
  * @param ref
  *   a page about it
  */
final case class TrustMarkDelegationClaims(
    iss: EntityId,
    sub: EntityId,
    trustMarkType: TrustMarkType,
    iat: Instant,
    exp: Option[Instant] = None,
    ref: Option[WebUrl] = None
) derives CanEqual

object TrustMarkDelegationClaims {
  given JsonValueCodec[TrustMarkDelegationClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
