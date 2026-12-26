package oidc.jarm

import io.github.iltotore.iron.*
import oauth.*
import oidc.*

// JWT Secured Authorization Response Mode for OAuth 2.0 (JARM).

/** The JWT of an authorization response, signed, or signed and then encrypted (section 2.2). Its claims are the
  * [[AuthorizationResponseClaims]], so it can hold a code or a token.
  */
final class AuthorizationResponseJwt private (value: String :| JwtText) extends Credential[JwtText](value)
object AuthorizationResponseJwt
    extends CredentialCompanion[AuthorizationResponseJwt, JwtText](new AuthorizationResponseJwt(_))
