package oauth

import io.github.iltotore.iron.*

// RFC 8628, OAuth 2.0 Device Authorization Grant.

/** A `device_code` (section 3.2), with which the device gets the tokens. */
final class DeviceCode private (value: String :| SecretText) extends Credential[SecretText](value)
object DeviceCode extends CredentialCompanion[DeviceCode, SecretText](new DeviceCode(_))
