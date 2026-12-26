package oauth.grants

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** One of the `scopes` of a [[GrantStatus]]: a scope, and the APIs it is for. */
final case class GrantScope(scope: Scope, resource: Option[List[ResourceUri]] = None) derives CanEqual

object GrantScope {
  given JsonValueCodec[GrantScope] = JsonCodecMaker.make(JsonCodecs.config)
}
