package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oidc.*

/** The claims about a person that Identity Assurance adds (Claims Registration section 4.1), and those that were
  * checked. Read them from the same JSON as [[oidc.StandardClaims]]: an ID token, a UserInfo response, or the `claims`
  * of [[VerifiedClaims]].
  *
  * @param nationalities
  *   a country for each
  * @param birthFamilyName
  *   the name at birth, or at least as a child
  * @param title
  *   such as `Dr`
  * @param msisdn
  *   the number of the mobile phone, with digits only
  * @param alsoKnownAs
  *   such as a stage name
  * @param verifiedClaims
  *   the claims that were checked. In JSON, a single one is written without a list
  */
final case class IdentityAssuranceClaims(
    placeOfBirth: Option[PlaceOfBirth] = None,
    nationalities: Option[List[CountryCode]] = None,
    birthFamilyName: Option[FamilyName] = None,
    birthGivenName: Option[GivenName] = None,
    birthMiddleName: Option[MiddleName] = None,
    salutation: Option[DisplayText] = None,
    title: Option[DisplayText] = None,
    msisdn: Option[PhoneNumber] = None,
    alsoKnownAs: Option[FullName] = None,
    verifiedClaims: Option[NonEmptyList[VerifiedClaims]] = None
) derives CanEqual

object IdentityAssuranceClaims {
  private given JsonValueCodec[NonEmptyList[VerifiedClaims]] = JsonCodecs.oneOrMore

  given JsonValueCodec[IdentityAssuranceClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
