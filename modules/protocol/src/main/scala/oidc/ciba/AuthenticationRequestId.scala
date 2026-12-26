package oidc.ciba

import io.github.iltotore.iron.*
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** An `auth_req_id` (section 7.3), with which the client gets the tokens. */
final class AuthenticationRequestId private (value: String :| AuthenticationRequestIdText)
    extends Credential[AuthenticationRequestIdText](value)
object AuthenticationRequestId
    extends CredentialCompanion[AuthenticationRequestId, AuthenticationRequestIdText](new AuthenticationRequestId(_))
