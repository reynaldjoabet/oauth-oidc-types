package oauth

import io.github.iltotore.iron.*

/** A `client_assertion` that is a JWT (RFC 7523 section 2.2). Whoever has it can act as the client until it expires. */
final class ClientAssertion private (value: String :| JwtText) extends Credential[JwtText](value)
object ClientAssertion extends CredentialCompanion[ClientAssertion, JwtText](new ClientAssertion(_))
