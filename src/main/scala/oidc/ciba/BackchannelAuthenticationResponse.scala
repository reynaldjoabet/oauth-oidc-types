package oidc.ciba

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** The answer to a backchannel authentication request (section 7.3).
  *
  * @param authReqId
  *   what the client asks the token endpoint with
  * @param expiresIn
  *   how long it works
  * @param interval
  *   how long the client waits between requests. When it is missing: 5 seconds
  */
final case class BackchannelAuthenticationResponse(
    authReqId: AuthenticationRequestId,
    expiresIn: PositiveSeconds,
    interval: Option[PositiveSeconds] = None
) derives CanEqual

object BackchannelAuthenticationResponse {
  given JsonValueCodec[BackchannelAuthenticationResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
