package oidc.nativesso

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// OpenID Connect Native SSO for Mobile Apps 1.0, draft 07. It is not final, so its names can still change.
//
// The first app signs the user in with the scope oidc.StandardScope.DeviceSso and gets a device secret next to its ID
// token. Another app of the same vendor then exchanges the two for tokens of its own (section 4.1):
//
//   grant_type           GrantType.TokenExchange
//   audience             the issuer of the ID token
//   subject_token        the ID token
//   subject_token_type   TokenTypeId.IdToken
//   actor_token          the device secret
//   actor_token_type     TokenTypeId.DeviceSecret
//
// If the user has to agree to something first, the error is OidcErrorCode.InteractionRequired, and the app starts a
// normal sign-in.

/** A `ds_hash` (section 3.4.1), which binds an ID token to a device secret. Only the server that made it can check it:
  * the draft does not say how it is computed, so unlike an `at_hash` it can be any text.
  */
type DeviceSecretHash = DeviceSecretHash.T
object DeviceSecretHash extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}
