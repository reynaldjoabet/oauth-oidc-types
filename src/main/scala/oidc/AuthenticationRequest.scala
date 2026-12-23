package oidc

import io.github.iltotore.iron.*
import oauth.*

// The values of an authentication request, OpenID Connect Core 1.0 section 3.1.2.1. `max_age` is `oauth.Seconds`, and
// `ui_locales` holds `oauth.LanguageTag`s.

/** One value of `prompt`. Extensions add their own. */
type Prompt = Prompt.T
object Prompt extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // `none`: do not show anything
  val NoInteraction: Prompt = Prompt("none")
  val Login: Prompt         = Prompt("login")
  val Consent: Prompt       = Prompt("consent")
  val SelectAccount: Prompt = Prompt("select_account")
  // Initiating User Registration via OpenID Connect 1.0
  val CreateAccount: Prompt = Prompt("create")
}

/** A `display`: how the login page should look. */
type Display = Display.T
object Display extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Page: Display  = Display("page")
  val Popup: Display = Display("popup")
  val Touch: Display = Display("touch")
  val Wap: Display   = Display("wap")
}

/** A `login_hint`: who is probably signing in. It is only a hint, and can be anything. */
type LoginHint = LoginHint.T
object LoginHint extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}
