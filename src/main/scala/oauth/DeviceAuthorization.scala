package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given

// RFC 8628, OAuth 2.0 Device Authorization Grant.

/** A `device_code` (section 3.2), with which the device gets the tokens. */
final class DeviceCode private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object DeviceCode extends CredentialCompanion[DeviceCode, VisibleAscii](new DeviceCode(_))

/** A `user_code` (section 3.2), which the user types in. Remove dashes and change case before comparing (section 6.1).
  */
final class UserCode private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object UserCode extends CredentialCompanion[UserCode, VisibleAscii](new UserCode(_))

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

/** A `verification_uri_complete` (section 3.2): the page with the user code already in it. */
final class VerificationUriComplete private (value: String :| WebText) extends Credential[WebText](value)
object VerificationUriComplete
    extends CredentialCompanion[VerificationUriComplete, WebText](new VerificationUriComplete(_))
