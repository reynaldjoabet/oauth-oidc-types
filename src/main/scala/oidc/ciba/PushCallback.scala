package oidc.ciba

import com.github.plokhotnyuk.jsoniter_scala.core.*
import oauth.*
import oidc.OpenIdTokenResponse

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** The server sends the tokens to the client (section 10.3.1), with [[DeliveryMode.Push]]: one JSON object with both.
  * The client checks that the hashes in the ID token are those of the access token, the refresh token and the
  * `authReqId`.
  */
final case class PushCallback(authReqId: AuthenticationRequestId, tokens: OpenIdTokenResponse) derives CanEqual

object PushCallback {
  given JsonValueCodec[PushCallback] =
    JsonCodecs.merged[PingCallback, OpenIdTokenResponse, PushCallback]((ping, tokens) =>
      PushCallback(ping.authReqId, tokens)
    )(callback => (PingCallback(callback.authReqId), callback.tokens))
}
