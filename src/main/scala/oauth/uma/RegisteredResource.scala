package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import oauth.*

/** The answer when an API reads a resource (UMA 2.0 Federated Authorization section 3.2.2): one JSON object with both.
  */
final case class RegisteredResource(registration: ResourceRegistrationResponse, description: ResourceDescription)
    derives CanEqual

object RegisteredResource {
  given JsonValueCodec[RegisteredResource] =
    JsonCodecs.merged(RegisteredResource.apply)(resource => (resource.registration, resource.description))
}
