package oauth.device

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

// RFC 8628, OAuth 2.0 Device Authorization Grant.

/** The answer to a device authorization request (section 3.2).
  *
  * @param deviceCode
  *   what the device asks the token endpoint with
  * @param userCode
  *   what the user types in
  * @param verificationUri
  *   where the user types it in. Short, because the user types this too
  * @param verificationUriComplete
  *   the same with the user code in it, for example as a QR code. So it hides its value as well
  * @param expiresIn
  *   how long both codes work
  * @param interval
  *   how long the device waits between requests. When it is missing: 5 seconds
  */
final case class DeviceAuthorizationResponse(
    deviceCode: DeviceCode,
    userCode: UserCode,
    verificationUri: WebUrl,
    verificationUriComplete: Option[VerificationUriComplete] = None,
    expiresIn: Seconds,
    interval: Option[Seconds] = None
) derives CanEqual

object DeviceAuthorizationResponse {
  given JsonValueCodec[DeviceAuthorizationResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
