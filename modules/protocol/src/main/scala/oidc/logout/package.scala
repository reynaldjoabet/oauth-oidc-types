package oidc.logout

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// OpenID Connect Session Management 1.0, RP-Initiated Logout 1.0, Front-Channel Logout 1.0 and Back-Channel Logout 1.0.

/** A `sid`, which names a session to the relying party. Its syntax is that of a client id (Front-Channel Logout section
  * 3). It appears in logout URLs, so it is not a credential: having it must give no access.
  */
type SessionId = SessionId.T
object SessionId extends RefinedSubtype[String, VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `logout_hint` (RP-Initiated Logout section 2): who is logging out. Like a [[oidc.LoginHint]], it can be anything.
  * That it has the same longest length is our own rule.
  */
type LogoutHint = LogoutHint.T
object LogoutHint extends RefinedSubtype[String, MinLength[1] & MaxLength[255]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `session_state` (Session Management section 3): the state of the login, which a client compares. No spaces. */
type SessionState = SessionState.T
object SessionState
    extends RefinedSubtype[String, DescribedAs[CompiledMatch["[^ ]+"], "Should not be empty or contain a space"]] {
  given CanEqual[T, T] = CanEqual.derived
}
