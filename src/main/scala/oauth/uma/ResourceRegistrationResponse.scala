package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The answer when an API has registered or changed a resource (UMA 2.0 Federated Authorization section 3.2).
  *
  * @param id
  *   the member `_id`
  * @param userAccessPolicyUri
  *   where the owner decides who may use the resource
  */
final case class ResourceRegistrationResponse(
    @named("_id") id: ResourceId,
    userAccessPolicyUri: Option[WebUrl] = None
) derives CanEqual

object ResourceRegistrationResponse {
  given JsonValueCodec[ResourceRegistrationResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
