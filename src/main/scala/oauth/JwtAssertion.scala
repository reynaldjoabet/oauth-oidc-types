package oauth

import io.github.iltotore.iron.*

/** The `assertion` of the JWT bearer grant (RFC 7523 section 2.1). */
final class JwtAssertion private (value: String :| CompactJwt) extends Credential[CompactJwt](value)
object JwtAssertion extends CredentialCompanion[JwtAssertion, CompactJwt](new JwtAssertion(_))
