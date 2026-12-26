package oauth

import io.github.iltotore.iron.*

// RFC 8693, OAuth 2.0 Token Exchange.

/** A token that may be of any kind, so only its characters are checked: a `subject_token` or `actor_token` (section
  * 2.1), or the `token` that is revoked or introspected.
  */
final class SecurityToken private (value: String :| TokenText) extends Credential[TokenText](value)
object SecurityToken extends CredentialCompanion[SecurityToken, TokenText](new SecurityToken(_))
