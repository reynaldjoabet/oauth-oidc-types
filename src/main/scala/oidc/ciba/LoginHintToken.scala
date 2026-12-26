package oidc.ciba

import io.github.iltotore.iron.*
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** A `login_hint_token` (section 7.1), which says who should sign in. Its format is up to the server, so only the
  * characters and the length are checked, which is our own rule.
  */
final class LoginHintToken private (value: String :| TokenText) extends Credential[TokenText](value)
object LoginHintToken extends CredentialCompanion[LoginHintToken, TokenText](new LoginHintToken(_))
