package oidc.ciba

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** The server tells the client that there will be no tokens (section 12), with [[DeliveryMode.Push]]. */
final case class PushErrorCallback(
    authReqId: AuthenticationRequestId,
    error: ErrorCode,
    errorDescription: Option[ErrorDescription] = None,
    errorUri: Option[ErrorUri] = None
) derives CanEqual

object PushErrorCallback {
  given JsonValueCodec[PushErrorCallback] = JsonCodecMaker.make(JsonCodecs.config)
}
