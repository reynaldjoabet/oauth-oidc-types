package oauth

import io.github.iltotore.iron.*

/** A `client_secret` (RFC 6749 appendix A.2). Refusing an empty one is our own rule. */
final class ClientSecret private (value: String :| SecretText) extends Credential[SecretText](value)
object ClientSecret extends CredentialCompanion[ClientSecret, SecretText](new ClientSecret(_))
