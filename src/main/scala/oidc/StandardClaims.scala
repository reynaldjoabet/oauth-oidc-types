package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

// OpenID Connect Core 1.0.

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
