package oauth.uma

import io.github.iltotore.iron.*
import oauth.*

/** A `claim_token` (UMA 2.0 Grant section 3.3.1): claims about the person who uses the client. Its [[ClaimTokenFormat]]
  * says how to read it. The characters and the length are our own rule.
  */
final class ClaimToken private (value: String :| TokenText) extends Credential[TokenText](value)
object ClaimToken extends CredentialCompanion[ClaimToken, TokenText](new ClaimToken(_))
