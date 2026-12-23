package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.SignedJwt

/** The claims of a trust mark (section 7.1): its issuer confirms that an entity meets some rules. Its `typ` header is
  * [[oauth.jose.JwtType.TrustMark]]. A mark can have other claims, which are skipped.
  *
  * @param sub
  *   the entity that has the mark
  * @param exp
  *   when it is missing, the mark does not expire
  * @param logoUri
  *   a picture for people
  * @param ref
  *   a page that explains the mark
  * @param delegation
  *   required if someone else owns the type of the mark: a JWT with [[TrustMarkDelegationClaims]]
  */
final case class TrustMarkClaims(
    iss: EntityId,
    sub: EntityId,
    trustMarkType: TrustMarkType,
    iat: Instant,
    exp: Option[Instant] = None,
    logoUri: Option[WebUrl] = None,
    ref: Option[WebUrl] = None,
    delegation: Option[SignedJwt] = None
) derives CanEqual

object TrustMarkClaims {
  given JsonValueCodec[TrustMarkClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
