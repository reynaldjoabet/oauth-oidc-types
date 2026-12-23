package oauth.pkce

import io.github.iltotore.iron.*
import oauth.*

// RFC 7636, Proof Key for Code Exchange (PKCE).

/** A `code_verifier` (section 4.1). The client keeps it secret until it exchanges the code. */
final class CodeVerifier private (value: String :| PkceText) extends Credential[PkceText](value)
object CodeVerifier extends CredentialCompanion[CodeVerifier, PkceText](new CodeVerifier(_))
