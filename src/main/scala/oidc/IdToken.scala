package oidc

import io.github.iltotore.iron.*
import oauth.*

// OpenID Connect Core 1.0.

/** An ID token in compact form (section 2), signed, or signed and then encrypted. Only the shape is checked, not the
  * signature.
  */
final class IdToken private (value: String :| JwtText) extends Credential[JwtText](value)
object IdToken                                         extends CredentialCompanion[IdToken, JwtText](new IdToken(_))
