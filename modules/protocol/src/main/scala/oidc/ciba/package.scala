package oidc.ciba

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** A `binding_message` (section 7.1), shown on both devices so that the user can see that they belong together. It
  * should be short; at most 100 characters is our own rule. A server may accept less: Keycloak has 50, and only
  * letters, digits and some signs, without spaces.
  */
type BindingMessage = BindingMessage.T
object BindingMessage extends RefinedSubtype[String, MinLength[1] & MaxLength[100]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `backchannel_token_delivery_mode` (section 5). */
type DeliveryMode = DeliveryMode.T
object DeliveryMode extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The client asks the token endpoint again and again. */
  val Poll: DeliveryMode = DeliveryMode("poll")

  /** The server tells the client when to ask the token endpoint. */
  val Ping: DeliveryMode = DeliveryMode("ping")

  /** The server sends the tokens to the client. */
  val Push: DeliveryMode = DeliveryMode("push")
}

// --- Rules ---

/** At most what Keycloak accepts for a request parameter. */
type CibaUserCodeText = MinLength[1] & MaxLength[4000]

/** Letters, digits, `.`, `-` and `_` (section 7.3). */
type AuthenticationRequestIdText =
  MaxLength[4000] &
    DescribedAs[CompiledMatch["[A-Za-z0-9._-]+"], "Should be letters, digits, '.', '-' or '_', and not empty"]

/** At most 1024 characters of a bearer token (section 7.1). */
type ClientNotificationTokenText =
  DescribedAs[MaxLength[1024] & Token68, "Should be a bearer token of at most 1024 characters"]
