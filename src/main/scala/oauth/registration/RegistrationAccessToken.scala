package oauth.registration

import io.github.iltotore.iron.*
import oauth.*

/** A `registration_access_token` (RFC 7592 section 3), with which a client changes its own registration. */
final class RegistrationAccessToken private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object RegistrationAccessToken
    extends CredentialCompanion[RegistrationAccessToken, VisibleAscii](new RegistrationAccessToken(_))
