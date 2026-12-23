package oauth.device

import io.github.iltotore.iron.*
import oauth.*

// RFC 8628, OAuth 2.0 Device Authorization Grant.

/** A `user_code` (section 3.2), which the user types in. Remove dashes and change case before comparing (section 6.1).
  */
final class UserCode private (value: String :| SecretText) extends Credential[SecretText](value)
object UserCode extends CredentialCompanion[UserCode, SecretText](new UserCode(_))
