package oidc

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// The refined types of the package, by specification, and after them the rules that they are made of. Documents and
// credentials are in files of their own.

// The values of an authentication request, OpenID Connect Core 1.0 section 3.1.2.1. `max_age` is `oauth.Seconds`, and
// `ui_locales` holds `oauth.LanguageTag`s.

/** One value of `prompt`. Extensions add their own. */
type Prompt = Prompt.T
object Prompt extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** `none`: show no page. If one is needed, the answer is an error, usually `login_required`. Cannot be combined with
    * another value.
    */
  val NoInteraction: Prompt = Prompt("none")

  /** Ask the user to sign in again, even if they already are. */
  val Login: Prompt = Prompt("login")

  /** Ask the user for consent before anything is returned. */
  val Consent: Prompt = Prompt("consent")

  /** Let the user choose one of their accounts. */
  val SelectAccount: Prompt = Prompt("select_account")

  // Initiating User Registration via OpenID Connect 1.0

  /** Show the page to create an account instead of the login page. Better not combined with another value. */
  val CreateAccount: Prompt = Prompt("create")
}

/** A `display`: how the login page should look. */
type Display = Display.T
object Display extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** A full page. The default. */
  val Page: Display = Display("page")

  /** A popup window. */
  val Popup: Display = Display("popup")

  /** A device with a touch screen. */
  val Touch: Display = Display("touch")

  /** An old mobile phone (a "feature phone"). */
  val Wap: Display = Display("wap")
}

/** A `login_hint`: who is probably signing in. It is only a hint, and can be anything. */
type LoginHint = LoginHint.T
object LoginHint extends RefinedSubtype[String, MinLength[1] & MaxLength[255]] {
  given CanEqual[T, T] = CanEqual.derived
}

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** A `binding_message` (section 7.1), shown on both devices so that the user can see that they belong together. */
type BindingMessage = BindingMessage.T
object BindingMessage extends RefinedSubtype[String, MinLength[1] & MaxLength[4000]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `backchannel_token_delivery_mode` (section 5). */
type TokenDeliveryMode = TokenDeliveryMode.T
object TokenDeliveryMode extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The client asks the token endpoint again and again. */
  val Poll: TokenDeliveryMode = TokenDeliveryMode("poll")

  /** The server tells the client when to ask the token endpoint. */
  val Ping: TokenDeliveryMode = TokenDeliveryMode("ping")

  /** The server sends the tokens to the client. */
  val Push: TokenDeliveryMode = TokenDeliveryMode("push")
}

// OpenID Connect Core 1.0: the values in an ID token.

/** The `nonce` of an authentication request, repeated in the ID token (section 2). Case-sensitive. */
type Nonce = Nonce.T
object Nonce extends RefinedSubtype[String, MinLength[1] & MaxLength[4000]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `sub` of an ID token (section 2): at most 255 ASCII characters, never given to another user of the same issuer.
  * Case-sensitive.
  */
type SubjectIdentifier = SubjectIdentifier.T
object SubjectIdentifier
    extends RefinedSubtype[String, DescribedAs[Match["\\p{ASCII}{1,255}"], "Should be 1 to 255 ASCII characters"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `at_hash` or `c_hash` (sections 3.1.3.6 and 3.3.2.11): the left half of the hash of an access token or a code. */
type TokenHash = TokenHash.T
object TokenHash extends RefinedSubtype[String, Base64UrlText] {
  given CanEqual[T, T] = CanEqual.derived
}

// Values of OpenID Connect Discovery 1.0 and Dynamic Client Registration 1.0.

/** A `subject_type` (Core section 8). */
type SubjectType = SubjectType.T
object SubjectType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** Every client gets the same `sub` for a user. */
  val Public: SubjectType = SubjectType("public")

  /** Each client gets another `sub` for the same user, so that clients cannot compare what a user does. */
  val Pairwise: SubjectType = SubjectType("pairwise")
}

/** An `application_type` (Registration section 2). */
type ApplicationType = ApplicationType.T
object ApplicationType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** Runs on a server. The default. With the implicit grant, its redirect URIs must be https and not `localhost`. */
  val Web: ApplicationType = ApplicationType("web")

  /** Runs on the user's device. Its redirect URIs have a scheme of its own, or are http URLs of the device itself.
    */
  val Native: ApplicationType = ApplicationType("native")
}

/** One of the `claim_types_supported` (Core section 5.6). */
type ClaimType = ClaimType.T
object ClaimType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The provider itself states the claim. Every provider supports these. */
  val Normal: ClaimType = ClaimType("normal")

  /** Another party states the claim, and the provider passes its signed JWT on. */
  val Aggregated: ClaimType = ClaimType("aggregated")

  /** Another party states the claim, and the provider says where to fetch it. */
  val Distributed: ClaimType = ClaimType("distributed")
}

// OpenID Connect Session Management 1.0, Front-Channel Logout 1.0 and Back-Channel Logout 1.0.

/** A `sid`, which names a session to the relying party. Its syntax is that of a client id (Front-Channel Logout section
  * 3). It appears in logout URLs, so it is not a credential: having it must give no access.
  */
type SessionId = SessionId.T
object SessionId extends RefinedSubtype[String, VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `session_state` (Session Management section 3): the state of the login, which a client compares. No spaces. */
type SessionState = SessionState.T
object SessionState
    extends RefinedSubtype[String, DescribedAs[Match["[^ ]+"], "Should not be empty or contain a space"]] {
  given CanEqual[T, T] = CanEqual.derived
}

// OpenID Connect Core 1.0 section 5.1, the claims about a person. The section says little about their characters, so
// neither do most rules here. A claim without a value is left out (section 5.3.2), so none is empty.

/** A `given_name`: one or more first names, separated by spaces. */
type GivenName = GivenName.T
object GivenName extends RefinedSubtype[String, MinLength[1] & MaxLength[255]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `family_name`: one or more last names, separated by spaces. */
type FamilyName = FamilyName.T
object FamilyName extends RefinedSubtype[String, MinLength[1] & MaxLength[255]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `middle_name`: one or more, separated by spaces. */
type MiddleName = MiddleName.T
object MiddleName extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `email`, in the `addr-spec` syntax of RFC 5322 section 3.4.1. Comments, folded lines and the obsolete forms,
  * which that syntax also allows, are refused: that is our own rule. So `user@localhost` is accepted. Whether the
  * address exists is not checked.
  */
type Email = Email.T
object Email extends RefinedSubtype[String, MaxLength[255] & EmailAddress] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `phone_number`. The E.164 format is only recommended, and the examples of the specification contain spaces and
  * brackets, so any text is accepted.
  */
type PhoneNumber = PhoneNumber.T
object PhoneNumber extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `birthdate`: `YYYY-MM-DD`, where the year `0000` means it is left out, or only `YYYY`. Whether the month has that
  * many days is not checked.
  */
type Birthdate = Birthdate.T
object Birthdate
    extends RefinedSubtype[String, DescribedAs[Match[
      "[0-9]{4}(?:-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01]))?"
    ], "Should be YYYY-MM-DD or YYYY"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `name`: the whole name, as it should be shown. */
type FullName = FullName.T
object FullName extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `nickname`. */
type Nickname = Nickname.T
object Nickname extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `preferred_username`. It can be anything, and two users can have the same one, so it must not be used to recognise
  * a user.
  */
type PreferredUsername = PreferredUsername.T
object PreferredUsername extends RefinedSubtype[String, MinLength[1] & MaxLength[255]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `gender`. The specification defines two values and allows others. */
type Gender = Gender.T
object Gender extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val Female: Gender = Gender("female")
  val Male: Gender   = Gender("male")
}

/** A `zoneinfo`, such as `Europe/Paris`. Whether the time zone exists is not checked. */
type ZoneInfo = ZoneInfo.T
object ZoneInfo extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `locale`: a language tag. It may have `_` instead of `-`, as some servers write it. */
type Locale = Locale.T
object Locale
    extends RefinedSubtype[String, DescribedAs[Match[
      "[A-Za-z]{1,8}(?:[-_][A-Za-z0-9]{1,8})*+"
    ], "Should be a language tag such as en-US"]] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

/** At most what Keycloak accepts for a request parameter. */
type CibaUserCodeText = MinLength[1] & MaxLength[4000]

/** Letters, digits, `.`, `-` and `_` (section 7.3). */
type AuthenticationRequestIdText =
  MaxLength[4000] & DescribedAs[Match["[A-Za-z0-9._-]+"], "Should be letters, digits, '.', '-' or '_', and not empty"]

/** At most 1024 characters of a bearer token (section 7.1). */
type ClientNotificationTokenText =
  DescribedAs[MaxLength[1024] & Token68, "Should be a bearer token of at most 1024 characters"]

/** `local-part "@" domain` of RFC 5322 section 3.4.1, each a dot-atom or its quoted form. */
type EmailAddress =
  DescribedAs[
    Match[
      "(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++)*+|\"(?:[\\x20\\x09\\x21\\x23-\\x5B\\x5D-\\x7E]|\\\\[\\x20-\\x7E\\x09])*+\")@(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++)*+|\\[[\\x21-\\x5A\\x5E-\\x7E]*+\\])"
    ],
    "Should be an e-mail address"
  ]
