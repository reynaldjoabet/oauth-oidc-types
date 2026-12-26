package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** One of the `permissions` of an [[oauth.introspection.IntrospectionResponse]] (UMA 2.0 Federated Authorization
  * section 5.1.1). There they are kept as JSON, because a server can have a format of its own:
  * `JsonDocument.read[GrantedPermission](found.json)`.
  *
  * @param exp
  *   when the permission ends. The token can end before it
  */
final case class GrantedPermission(
    resourceId: ResourceId,
    resourceScopes: List[ScopeToken],
    exp: Option[Instant] = None,
    iat: Option[Instant] = None,
    nbf: Option[Instant] = None
) derives CanEqual

object GrantedPermission {
  given JsonValueCodec[GrantedPermission] = JsonCodecMaker.make(JsonCodecs.config)
}
