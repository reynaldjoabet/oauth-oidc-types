package oauth

import io.github.iltotore.iron.*

/** An authorization `code` (RFC 6749 appendix A.11). */
final class AuthorizationCode private (value: String :| SecretText) extends Credential[SecretText](value)
object AuthorizationCode extends CredentialCompanion[AuthorizationCode, SecretText](new AuthorizationCode(_))
