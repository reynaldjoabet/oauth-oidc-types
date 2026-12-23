package oauth

import io.github.iltotore.iron.*

/** The `assertion` of the JWT bearer grant (RFC 7523 section 2.1). */
final class JwtAssertion private (value: String :| JwtText) extends Credential[JwtText](value)
object JwtAssertion extends CredentialCompanion[JwtAssertion, JwtText](new JwtAssertion(_))
