package oauth.jose

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

/** The name of a claim (RFC 7519 section 2): any string. Refusing the empty one is our own rule. The constants are the
  * claims of OAuth, OpenID Connect and the specifications they use, from the JSON Web Token Claims registry of IANA,
  * read on 2026-12-23. Those for other fields, such as telephony, domain registration or hardware attestation, are left
  * out.
  */
type ClaimName = ClaimName.T
object ClaimName extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7519
  val Iss: ClaimName = ClaimName("iss")
  val Sub: ClaimName = ClaimName("sub")
  val Aud: ClaimName = ClaimName("aud")
  val Exp: ClaimName = ClaimName("exp")
  val Nbf: ClaimName = ClaimName("nbf")
  val Iat: ClaimName = ClaimName("iat")
  val Jti: ClaimName = ClaimName("jti")
  // OpenID Connect Core 1.0
  val Name: ClaimName                = ClaimName("name")
  val GivenName: ClaimName           = ClaimName("given_name")
  val FamilyName: ClaimName          = ClaimName("family_name")
  val MiddleName: ClaimName          = ClaimName("middle_name")
  val Nickname: ClaimName            = ClaimName("nickname")
  val PreferredUsername: ClaimName   = ClaimName("preferred_username")
  val Profile: ClaimName             = ClaimName("profile")
  val Picture: ClaimName             = ClaimName("picture")
  val Website: ClaimName             = ClaimName("website")
  val Email: ClaimName               = ClaimName("email")
  val EmailVerified: ClaimName       = ClaimName("email_verified")
  val Gender: ClaimName              = ClaimName("gender")
  val Birthdate: ClaimName           = ClaimName("birthdate")
  val Zoneinfo: ClaimName            = ClaimName("zoneinfo")
  val Locale: ClaimName              = ClaimName("locale")
  val PhoneNumber: ClaimName         = ClaimName("phone_number")
  val PhoneNumberVerified: ClaimName = ClaimName("phone_number_verified")
  val Address: ClaimName             = ClaimName("address")
  val UpdatedAt: ClaimName           = ClaimName("updated_at")
  val Azp: ClaimName                 = ClaimName("azp")
  val Nonce: ClaimName               = ClaimName("nonce")
  val AuthTime: ClaimName            = ClaimName("auth_time")
  val AtHash: ClaimName              = ClaimName("at_hash")
  val CHash: ClaimName               = ClaimName("c_hash")
  val Acr: ClaimName                 = ClaimName("acr")
  val Amr: ClaimName                 = ClaimName("amr")
  val SubJwk: ClaimName              = ClaimName("sub_jwk")
  val ClaimNames: ClaimName          = ClaimName("_claim_names")
  val ClaimSources: ClaimName        = ClaimName("_claim_sources")
  // RFC 7800
  val Cnf: ClaimName = ClaimName("cnf")
  // RFC 8417
  val Events: ClaimName = ClaimName("events")
  val Toe: ClaimName    = ClaimName("toe")
  val Txn: ClaimName    = ClaimName("txn")
  // OpenID Connect Front-Channel Logout 1.0
  val Sid: ClaimName = ClaimName("sid")
  // RFC 8485
  val Vot: ClaimName = ClaimName("vot")
  val Vtm: ClaimName = ClaimName("vtm")
  // RFC 8693
  val Act: ClaimName      = ClaimName("act")
  val Scope: ClaimName    = ClaimName("scope")
  val ClientId: ClaimName = ClaimName("client_id")
  val MayAct: ClaimName   = ClaimName("may_act")
  // RFC 9200
  val AceProfile: ClaimName = ClaimName("ace_profile")
  val Cnonce: ClaimName     = ClaimName("cnonce")
  val Exi: ClaimName        = ClaimName("exi")
  // RFC 9068
  val Roles: ClaimName        = ClaimName("roles")
  val Groups: ClaimName       = ClaimName("groups")
  val Entitlements: ClaimName = ClaimName("entitlements")
  // RFC 9701
  val TokenIntrospection: ClaimName = ClaimName("token_introspection")
  // RFC 9396
  val AuthorizationDetails: ClaimName = ClaimName("authorization_details")
  // OpenID Identity Assurance Schema Definition 1.0
  val VerifiedClaims: ClaimName = ClaimName("verified_claims")
  // OpenID Connect for Identity Assurance Claims Registration 1.0
  val PlaceOfBirth: ClaimName    = ClaimName("place_of_birth")
  val Nationalities: ClaimName   = ClaimName("nationalities")
  val BirthFamilyName: ClaimName = ClaimName("birth_family_name")
  val BirthGivenName: ClaimName  = ClaimName("birth_given_name")
  val BirthMiddleName: ClaimName = ClaimName("birth_middle_name")
  val Salutation: ClaimName      = ClaimName("salutation")
  val Title: ClaimName           = ClaimName("title")
  val Msisdn: ClaimName          = ClaimName("msisdn")
  val AlsoKnownAs: ClaimName     = ClaimName("also_known_as")
  // RFC 9449
  val Htm: ClaimName = ClaimName("htm")
  val Htu: ClaimName = ClaimName("htu")
  val Ath: ClaimName = ClaimName("ath")
  // RFC 9493
  val SubId: ClaimName = ClaimName("sub_id")
  // RFC 9901
  val SelectiveDisclosureDigests: ClaimName       = ClaimName("_sd")
  val ArrayElementDigest: ClaimName               = ClaimName("...")
  val SelectiveDisclosureHashAlgorithm: ClaimName = ClaimName("_sd_alg")
  val SdHash: ClaimName                           = ClaimName("sd_hash")
  // OpenID Federation 1.0
  val Jwks: ClaimName               = ClaimName("jwks")
  val Metadata: ClaimName           = ClaimName("metadata")
  val Constraints: ClaimName        = ClaimName("constraints")
  val Crit: ClaimName               = ClaimName("crit")
  val Ref: ClaimName                = ClaimName("ref")
  val Delegation: ClaimName         = ClaimName("delegation")
  val LogoUri: ClaimName            = ClaimName("logo_uri")
  val AuthorityHints: ClaimName     = ClaimName("authority_hints")
  val TrustAnchorHints: ClaimName   = ClaimName("trust_anchor_hints")
  val TrustMarks: ClaimName         = ClaimName("trust_marks")
  val TrustMarkIssuers: ClaimName   = ClaimName("trust_mark_issuers")
  val TrustMarkOwners: ClaimName    = ClaimName("trust_mark_owners")
  val MetadataPolicy: ClaimName     = ClaimName("metadata_policy")
  val MetadataPolicyCrit: ClaimName = ClaimName("metadata_policy_crit")
  val SourceEndpoint: ClaimName     = ClaimName("source_endpoint")
  val Keys: ClaimName               = ClaimName("keys")
  val TrustMarkType: ClaimName      = ClaimName("trust_mark_type")
  val TrustChain: ClaimName         = ClaimName("trust_chain")
  val TrustAnchor: ClaimName        = ClaimName("trust_anchor")
  // Token Status List, approved as an RFC
  val Status: ClaimName     = ClaimName("status")
  val StatusList: ClaimName = ClaimName("status_list")
  val Ttl: ClaimName        = ClaimName("ttl")
  // SD-JWT VC, approved as an RFC
  val Vct: ClaimName          = ClaimName("vct")
  val VctIntegrity: ClaimName = ClaimName("vct#integrity")
  val AkaVcts: ClaimName      = ClaimName("aka_vcts")
  // OpenID Connect Client-Initiated Backchannel Authentication Flow 1.0 (not registered)
  val AuthReqId: ClaimName = ClaimName("urn:openid:params:jwt:claim:auth_req_id")
  val RtHash: ClaimName    = ClaimName("urn:openid:params:jwt:claim:rt_hash")
  // Financial-grade API Security Profile 1.0, Part 2 (not registered)
  val SHash: ClaimName = ClaimName("s_hash")
  // OpenID Connect Native SSO for Mobile Apps 1.0, a draft (not registered)
  val DsHash: ClaimName = ClaimName("ds_hash")
  // Attestation-Based Client Authentication, a draft (not registered)
  val Challenge: ClaimName = ClaimName("challenge")
  // OpenID for Verifiable Credential Issuance 1.0 (not registered)
  val AttestedKeys: ClaimName       = ClaimName("attested_keys")
  val KeyStorage: ClaimName         = ClaimName("key_storage")
  val UserAuthentication: ClaimName = ClaimName("user_authentication")
  val Certification: ClaimName      = ClaimName("certification")
  val WalletName: ClaimName         = ClaimName("wallet_name")
  val WalletLink: ClaimName         = ClaimName("wallet_link")
}
