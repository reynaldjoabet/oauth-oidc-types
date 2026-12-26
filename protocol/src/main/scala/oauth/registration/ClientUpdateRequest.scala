package oauth.registration

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** Replaces the registration of a client (RFC 7592 section 2.2), with PUT and the [[RegistrationAccessToken]]: one JSON
  * object with all of it. The answer is a [[ClientRegistrationResponse]]. The request that registers a client is its
  * [[ClientMetadata]] alone.
  *
  * @param clientSecret
  *   the one the client has. It cannot choose a new one
  * @param metadata
  *   all of it. What is missing is deleted
  */
final case class ClientUpdateRequest(
    clientId: ClientId,
    clientSecret: Option[ClientSecret] = None,
    metadata: ClientMetadata
) derives CanEqual

object ClientUpdateRequest {
  private final case class Identity(clientId: ClientId, clientSecret: Option[ClientSecret])
  private given JsonValueCodec[Identity] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[ClientUpdateRequest] =
    JsonCodecs.merged[Identity, ClientMetadata, ClientUpdateRequest]((identity, metadata) =>
      ClientUpdateRequest(identity.clientId, identity.clientSecret, metadata)
    )(request => (Identity(request.clientId, request.clientSecret), request.metadata))
}
