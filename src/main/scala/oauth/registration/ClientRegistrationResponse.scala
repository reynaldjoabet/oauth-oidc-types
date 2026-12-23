package oauth.registration

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import oauth.*

/** The answer to a registration (RFC 7591 section 3.2.1): one JSON object with both. */
final case class ClientRegistrationResponse(client: ClientInformation, metadata: ClientMetadata) derives CanEqual

object ClientRegistrationResponse {
  given JsonValueCodec[ClientRegistrationResponse] =
    JsonCodecs.merged(ClientRegistrationResponse.apply)(response => (response.client, response.metadata))
}
