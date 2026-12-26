package oidc.ciba

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** A `user_code` (section 7.1): a secret of the user, so that nobody else can send them login requests. */
final class CibaUserCode private (value: String :| CibaUserCodeText) extends Credential[CibaUserCodeText](value)
object CibaUserCode extends CredentialCompanion[CibaUserCode, CibaUserCodeText](new CibaUserCode(_))
