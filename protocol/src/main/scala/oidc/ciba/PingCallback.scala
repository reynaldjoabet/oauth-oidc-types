package oidc.ciba

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** The server tells the client that the user has finished (section 10.2), with [[DeliveryMode.Ping]]. The
  * [[ClientNotificationToken]] is in the `Authorization` header.
  */
final case class PingCallback(authReqId: AuthenticationRequestId) derives CanEqual

object PingCallback {
  given JsonValueCodec[PingCallback] = JsonCodecMaker.make(JsonCodecs.config)
}
