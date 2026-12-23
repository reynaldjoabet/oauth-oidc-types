package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** The answer to a backchannel authentication request (section 7.3). */
final case class BackchannelAuthenticationResponse(
    authReqId: AuthenticationRequestId,
    expiresIn: Seconds,
    // When it is missing, the client waits 5 seconds between requests.
    interval: Option[Seconds] = None
) derives CanEqual

object BackchannelAuthenticationResponse {
  given JsonValueCodec[BackchannelAuthenticationResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
