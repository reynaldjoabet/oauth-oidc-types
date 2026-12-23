package oauth

import io.github.iltotore.iron.*

// RFC 8693, OAuth 2.0 Token Exchange.

/** A `subject_token` or `actor_token` (section 2.1). It may be of any kind, so only its characters are checked. */
final class SecurityToken private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object SecurityToken extends CredentialCompanion[SecurityToken, VisibleAscii](new SecurityToken(_))
