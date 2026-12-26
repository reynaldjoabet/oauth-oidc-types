package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.uma.{PermissionTicket, RequiredClaim}

/** The refusal of a token request, and of the other endpoints that answer like it (RFC 6749 section 5.2).
  *
  * @param ticket
  *   for the next request. Always there with [[ErrorCode.NeedInfo]] and [[ErrorCode.RequestSubmitted]]
  * @param requiredClaims
  *   what the server wants to know about the user
  * @param redirectUser
  *   where to send the user, with a [[oauth.uma.ClaimsInteractionRequest]]
  * @param interval
  *   how long the client should wait before it asks again
  */
final case class ErrorResponse(
    error: ErrorCode,
    errorDescription: Option[ErrorDescription] = None,
    errorUri: Option[ErrorUri] = None,
    // User-Managed Access (UMA) 2.0 Grant section 3.3.6
    ticket: Option[PermissionTicket] = None,
    requiredClaims: Option[List[RequiredClaim]] = None,
    redirectUser: Option[HttpsUrl] = None,
    interval: Option[Seconds] = None
) derives CanEqual

object ErrorResponse {
  given JsonValueCodec[ErrorResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
