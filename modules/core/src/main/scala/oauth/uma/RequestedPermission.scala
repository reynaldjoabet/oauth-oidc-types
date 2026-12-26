package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** One entry of a [[PermissionRequest]]: a resource, and what the client wants to do with it. */
final case class RequestedPermission(resourceId: ResourceId, resourceScopes: List[ScopeToken]) derives CanEqual

object RequestedPermission {
  given JsonValueCodec[RequestedPermission] = JsonCodecMaker.make(JsonCodecs.config)
}
