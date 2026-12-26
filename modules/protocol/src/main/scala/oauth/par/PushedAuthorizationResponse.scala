package oauth.par

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.jar.*

// RFC 9126, OAuth 2.0 Pushed Authorization Requests.

/** The answer to a pushed authorization request (section 2.2).
  *
  * @param requestUri
  *   stands for the request. For one use
  * @param expiresIn
  *   how long it works
  */
final case class PushedAuthorizationResponse(
    requestUri: RequestUri,
    expiresIn: PositiveSeconds
) derives CanEqual

object PushedAuthorizationResponse {
  given JsonValueCodec[PushedAuthorizationResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
