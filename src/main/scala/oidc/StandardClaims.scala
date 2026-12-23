package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import io.github.iltotore.iron.constraint.all.*
import oauth.*
import oauth.JsonCodecs.given

// OpenID Connect Core 1.0 section 5.1, the claims about a person. The section says little about their characters, so
// neither do most rules here. A claim without a value is left out (section 5.3.2), so none is empty.

/** A `given_name`: one or more first names, separated by spaces. */
type GivenName = GivenName.T
object GivenName extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `family_name`: one or more last names, separated by spaces. */
type FamilyName = FamilyName.T
object FamilyName extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `middle_name`: one or more, separated by spaces. */
type MiddleName = MiddleName.T
object MiddleName extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `email`, in the `addr-spec` syntax of RFC 5322 section 3.4.1. Comments, folded lines and the obsolete forms,
  * which that syntax also allows, are refused: that is our own rule. So `user@localhost` is accepted. Whether the
  * address exists is not checked.
  */
type Email = Email.T
object Email extends RefinedSubtype[String, EmailAddress] {
  given CanEqual[T, T] = CanEqual.derived
}

/** `local-part "@" domain` of RFC 5322 section 3.4.1, each a dot-atom or its quoted form. */
type EmailAddress =
  DescribedAs[
    Match[
      "(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++)*+|\"(?:[\\x20\\x09\\x21\\x23-\\x5B\\x5D-\\x7E]|\\\\[\\x20-\\x7E\\x09])*+\")@(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++)*+|\\[[\\x21-\\x5A\\x5E-\\x7E]*+\\])"
    ],
    "Should be an e-mail address"
  ]

/** A `phone_number`. The E.164 format is only recommended, and the examples of the specification contain spaces and
  * brackets, so any text is accepted.
  */
type PhoneNumber = PhoneNumber.T
object PhoneNumber extends RefinedSubtype[String, NonEmpty] {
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
object FullName extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `nickname`. */
type Nickname = Nickname.T
object Nickname extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `preferred_username`. It can be anything, and two users can have the same one, so it must not be used to recognise
  * a user.
  */
type PreferredUsername = PreferredUsername.T
object PreferredUsername extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `gender`. The specification defines two values and allows others. */
type Gender = Gender.T
object Gender extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived

  val Female: Gender = Gender("female")
  val Male: Gender   = Gender("male")
}

/** A `zoneinfo`, such as `Europe/Paris`. Whether the time zone exists is not checked. */
type ZoneInfo = ZoneInfo.T
object ZoneInfo extends RefinedSubtype[String, NonEmpty] {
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

/** An `address` (section 5.1.1). `formatted` and `streetAddress` may have several lines. */
final case class Address(
    formatted: Option[String] = None,
    streetAddress: Option[String] = None,
    locality: Option[String] = None,
    region: Option[String] = None,
    postalCode: Option[String] = None,
    country: Option[String] = None
) derives CanEqual

object Address {
  given JsonValueCodec[Address] = JsonCodecMaker.make(JsonCodecs.config)
}

/** The claims about a person (section 5.1), from an ID token or the UserInfo endpoint. Claims in a chosen language,
  * such as `family_name#ja`, are skipped.
  */
final case class StandardClaims(
    name: Option[FullName] = None,
    givenName: Option[GivenName] = None,
    familyName: Option[FamilyName] = None,
    middleName: Option[MiddleName] = None,
    nickname: Option[Nickname] = None,
    preferredUsername: Option[PreferredUsername] = None,
    profile: Option[WebUrl] = None,
    picture: Option[WebUrl] = None,
    website: Option[WebUrl] = None,
    email: Option[Email] = None,
    emailVerified: Option[Boolean] = None,
    gender: Option[Gender] = None,
    birthdate: Option[Birthdate] = None,
    zoneinfo: Option[ZoneInfo] = None,
    locale: Option[Locale] = None,
    phoneNumber: Option[PhoneNumber] = None,
    phoneNumberVerified: Option[Boolean] = None,
    address: Option[Address] = None,
    updatedAt: Option[Instant] = None
) derives CanEqual

object StandardClaims {
  given JsonValueCodec[StandardClaims] = JsonCodecMaker.make(JsonCodecs.config)
}

/** The answer of the UserInfo endpoint (section 5.3.2). The client must check that `sub` is the one of the ID token. */
final case class UserInfoResponse(sub: SubjectIdentifier, claims: StandardClaims) derives CanEqual

object UserInfoResponse {
  private final case class SubjectOnly(sub: SubjectIdentifier)
  private given JsonValueCodec[SubjectOnly] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[UserInfoResponse] =
    JsonCodecs.merged[SubjectOnly, StandardClaims, UserInfoResponse]((subject, claims) =>
      UserInfoResponse(subject.sub, claims)
    )(response => (SubjectOnly(response.sub), response.claims))
}
