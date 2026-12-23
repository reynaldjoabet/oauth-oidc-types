package oauth.grants

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.ClaimName

/** What a grant allows now, from the grant management endpoint (section 6.4).
  *
  * @param claims
  *   the claims about the user that the client gets
  * @param lastUpdatedAt
  *   as in the example of the draft, whose text calls the member `last_updated`
  * @param expiresAt
  *   when it is missing, the grant does not expire by itself
  */
final case class GrantStatus(
    scopes: Option[List[GrantScope]] = None,
    claims: Option[List[ClaimName]] = None,
    authorizationDetails: Option[List[AuthorizationDetail]] = None,
    createdAt: Option[Instant] = None,
    lastUpdatedAt: Option[Instant] = None,
    expiresAt: Option[Instant] = None,
    updatedBy: Option[GrantUpdater] = None
) derives CanEqual

object GrantStatus {
  given JsonValueCodec[GrantStatus] = JsonCodecMaker.make(JsonCodecs.config)
}
