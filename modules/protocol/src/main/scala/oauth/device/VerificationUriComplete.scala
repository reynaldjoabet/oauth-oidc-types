package oauth.device

import io.github.iltotore.iron.*
import oauth.*

// RFC 8628, OAuth 2.0 Device Authorization Grant.

/** A `verification_uri_complete` (section 3.2): the page with the user code already in it. */
final class VerificationUriComplete private (value: String :| WebText) extends Credential[WebText](value)
object VerificationUriComplete
    extends CredentialCompanion[VerificationUriComplete, WebText](new VerificationUriComplete(_))
