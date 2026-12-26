package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** What an API says about a resource it protects (UMA 2.0 Federated Authorization section 3.1), to register it or to
  * change it. The answer is a [[ResourceRegistrationResponse]].
  *
  * @param resourceScopes
  *   what can be allowed for it
  * @param iconUri
  *   a picture for the owner
  * @param kind
  *   the member `type`
  */
final case class ResourceDescription(
    resourceScopes: List[ScopeToken],
    description: Option[DisplayText] = None,
    iconUri: Option[WebUrl] = None,
    name: Option[DisplayText] = None,
    @named("type") kind: Option[ResourceKind] = None
) derives CanEqual

object ResourceDescription {
  given JsonValueCodec[ResourceDescription] = JsonCodecMaker.make(JsonCodecs.config)
}
