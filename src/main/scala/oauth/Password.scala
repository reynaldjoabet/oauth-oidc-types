package oauth

import io.github.iltotore.iron.*

/** The `password` of the password grant (RFC 6749 appendix A.16). Refusing an empty one is our own rule. */
final class Password private (value: String :| PasswordText) extends Credential[PasswordText](value)
object Password extends CredentialCompanion[Password, PasswordText](new Password(_))
