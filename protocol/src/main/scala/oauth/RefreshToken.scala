package oauth

import io.github.iltotore.iron.*

/** A `refresh_token` (RFC 6749 appendix A.17). */
final class RefreshToken private (value: String :| TokenText) extends Credential[TokenText](value)
object RefreshToken extends CredentialCompanion[RefreshToken, TokenText](new RefreshToken(_))
