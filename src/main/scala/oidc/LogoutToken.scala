package oidc

import io.github.iltotore.iron.*
import oauth.*

// OpenID Connect Back-Channel Logout 1.0.

/** A `logout_token` (Back-Channel Logout section 2.4), signed, or signed and then encrypted. */
final class LogoutToken private (value: String :| CompactJwt) extends Credential[CompactJwt](value)
object LogoutToken extends CredentialCompanion[LogoutToken, CompactJwt](new LogoutToken(_))
