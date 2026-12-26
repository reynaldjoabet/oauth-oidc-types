package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import com.github.plokhotnyuk.jsoniter_scala.macros.JsonCodecMaker
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

// User-Managed Access (UMA) 2.0: the Grant, and Federated Authorization. Someone shares a resource with other people, who
// use clients of their own.
//
// - The API registers what it protects: ResourceDescription, answered by ResourceRegistrationResponse.
// - A client asks for a resource without a token. The API tells the server which permissions are needed, with a
//   PermissionRequest, and gives the client the ticket of the PermissionResponse in an oauth.challenge.Challenge.Uma.
// - The client sends the ticket to the token endpoint: oauth.TokenRequest.UmaTicket.
// - If the error is need_info, the oauth.ErrorResponse has a new ticket and says which claims are missing. The client
//   sends them with the next request, or sends the user to the server with a ClaimsInteractionRequest.

/** An `_id` or `resource_id`: names a resource that an API registered (Federated Authorization sections 3.2 and 4.1).
  */
type ResourceId = ResourceId.T
object ResourceId extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  /** The answer to a request for all resources (Federated Authorization section 3.2.5). */
  given list: JsonValueCodec[List[ResourceId]] = JsonCodecMaker.make
}

/** The `type` of a resource (Federated Authorization section 3.1): what it is, for example a URI for all photo albums.
  */
type ResourceKind = ResourceKind.T
object ResourceKind extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `claim_token_format` (Grant section 3.3.1): how the claims are written that a client sends. Can be a URI. */
type ClaimTokenFormat = ClaimTokenFormat.T
object ClaimTokenFormat extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  /** An ID token of OpenID Connect. */
  val IdToken: ClaimTokenFormat = ClaimTokenFormat("http://openid.net/specs/openid-connect-core-1_0.html#IDToken")
}
