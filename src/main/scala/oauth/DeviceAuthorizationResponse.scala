package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given

// RFC 8628, OAuth 2.0 Device Authorization Grant.

/** The answer to a device authorization request (section 3.2). */
final case class DeviceAuthorizationResponse(
    deviceCode: DeviceCode,
    userCode: UserCode,
    verificationUri: WebUrl,
    // Usually contains the user code, so it hides its value as well.
    verificationUriComplete: Option[VerificationUriComplete] = None,
    expiresIn: Seconds,
    // When it is missing, the device waits 5 seconds between requests.
    interval: Option[Seconds] = None
) derives CanEqual

object DeviceAuthorizationResponse {
  given JsonValueCodec[DeviceAuthorizationResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
