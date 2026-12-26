package oidc

import oauth.*
import oauth.jose.*

/** The scopes that OpenID Connect and its extensions define. They are ordinary [[oauth.ScopeToken]]s. */
object StandardScope {

  // OpenID Connect Core 1.0

  /** Makes a request an OpenID Connect request, so that the client gets an ID token (section 3.1.2.1). Without it, the
    * specification does not say what happens; usually there is no ID token.
    */
  val OpenId: ScopeToken = ScopeToken("openid")

  // Section 5.4: claims about the person

  /** The name, picture, birthdate and other claims about the person. */
  val Profile: ScopeToken = ScopeToken("profile")

  /** `email` and `email_verified`. */
  val Email: ScopeToken = ScopeToken("email")

  /** `address`. */
  val Address: ScopeToken = ScopeToken("address")

  /** `phone_number` and `phone_number_verified`. */
  val Phone: ScopeToken = ScopeToken("phone")

  // Section 11

  /** A refresh token that works while the user is away. The request also needs [[Prompt.Consent]], unless the server
    * allows it for another reason.
    */
  val OfflineAccess: ScopeToken = ScopeToken("offline_access")

  // OpenID Connect Native SSO for Mobile Apps 1.0 section 3.1, a draft

  /** A [[oidc.nativesso.DeviceSecret]], with which another app of the same vendor on the device can sign the user in.
    */
  val DeviceSso: ScopeToken = ScopeToken("device_sso")

  // International Government Assurance Profile (iGov) for OpenID Connect 1.0 section 4.2, a draft

  /** The user's identity documents, such as a passport. The scope is not enough: the request must also name the claims
    * in a [[ClaimsRequest]].
    */
  val Doc: ScopeToken = ScopeToken("doc")

  /** The claims about the person that each scope asks for (Core section 5.4). The other scopes ask for none by
    * themselves. `openid` asks for an ID token, whose own claims, such as `sub`, do not depend on the scope.
    */
  val Claims: Map[ScopeToken, Set[ClaimName]] =
    Map(
      Profile -> Set(
        ClaimName.Name,
        ClaimName.FamilyName,
        ClaimName.GivenName,
        ClaimName.MiddleName,
        ClaimName.Nickname,
        ClaimName.PreferredUsername,
        ClaimName.Profile,
        ClaimName.Picture,
        ClaimName.Website,
        ClaimName.Gender,
        ClaimName.Birthdate,
        ClaimName.Zoneinfo,
        ClaimName.Locale,
        ClaimName.UpdatedAt
      ),
      Email   -> Set(ClaimName.Email, ClaimName.EmailVerified),
      Address -> Set(ClaimName.Address),
      Phone   -> Set(ClaimName.PhoneNumber, ClaimName.PhoneNumberVerified)
    )

  /** The claims that a scope asks for. They are in the UserInfo response, or in the ID token if the client gets no
    * access token. `sub` is always there and not part of the result.
    */
  def claims(scope: Scope): Set[ClaimName] = scope.tokens.flatMap(Claims.getOrElse(_, Set.empty))
}
