package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import com.github.plokhotnyuk.jsoniter_scala.macros.JsonCodecMaker
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import io.github.iltotore.iron.jsoniter.given
import java.nio.charset.StandardCharsets.UTF_8
import java.util.Locale
import oauth.*

// OpenID Federation 1.0.
//
// Parties that do not know each other trust each other through others that vouch for them. Each party, an entity, signs
// statements: one about itself, its entity configuration, and one about each entity directly below it. The statements
// from an entity up to a trust anchor are its trust chain. They say which metadata it may have.
//
// The JWTs themselves are oauth.jose.SignedJwts, and their `typ` headers are in oauth.jose.JwtType.

/** The name of an entity: an https URL without query or fragment (section 1.2). For a server it is its issuer. */
type EntityId = EntityId.T
object EntityId extends RefinedSubtype[String, IssuerText] {
  given CanEqual[T, T] = CanEqual.derived

  /** The answer to a [[SubordinateListRequest]] (section 8.2.2) or a [[TrustMarkedListRequest]] (section 8.5.2). */
  given list: JsonValueCodec[List[EntityId]] = JsonCodecMaker.make
}

/** What an entity does (section 5.1). An entity can have several types. Other specifications add their own. */
type EntityType = EntityType.T
object EntityType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** Takes part in a federation. Its metadata is [[FederationEntityMetadata]]. */
  val FederationEntity: EntityType = EntityType("federation_entity")

  /** An OpenID Connect client. Its metadata is an [[oidc.OpenIdClientMetadata]]. */
  val OpenIdRelyingParty: EntityType = EntityType("openid_relying_party")

  /** An OpenID Connect server. Its metadata is an [[oidc.OpenIdProviderMetadata]]. */
  val OpenIdProvider: EntityType = EntityType("openid_provider")

  /** Its metadata is an [[oauth.metadata.AuthorizationServerMetadata]]. */
  val AuthorizationServer: EntityType = EntityType("oauth_authorization_server")

  /** Its metadata is an [[oauth.registration.ClientMetadata]]. */
  val Client: EntityType = EntityType("oauth_client")

  /** An API. Its metadata is an [[oauth.metadata.ProtectedResourceMetadata]]. */
  val ProtectedResource: EntityType = EntityType("oauth_resource")

  // OpenID for Verifiable Credential Issuance section 12.2.4

  /** Its metadata is an [[oidc.issuance.CredentialIssuerMetadata]]. */
  val CredentialIssuer: EntityType = EntityType("openid_credential_issuer")
}

/** The metadata of an entity, for each of its types. A subordinate statement may have only some members of it, so it is
  * kept as JSON; `metadata.read[OpenIdProviderMetadata](EntityType.OpenIdProvider)` reads one that is complete.
  */
type EntityMetadata = Map[EntityType, JsonObject]

extension (metadata: EntityMetadata) {

  /** The metadata of this type as a class, or what is wrong with it. None if the entity does not have the type. */
  def read[A: JsonValueCodec](entityType: EntityType): Option[Either[String, A]] =
    metadata.get(entityType).map(found => JsonDocument.readNested[A](found.json.getBytes(UTF_8)))
}

/** A `trust_mark_type` (section 7.1): what a trust mark says. Usually a URL, so that two never have the same. */
type TrustMarkType = TrustMarkType.T
object TrustMarkType extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `status` of a trust mark (section 8.4.2). */
type TrustMarkStatus = TrustMarkStatus.T
object TrustMarkStatus extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val Active: TrustMarkStatus  = TrustMarkStatus("active")
  val Expired: TrustMarkStatus = TrustMarkStatus("expired")
  val Revoked: TrustMarkStatus = TrustMarkStatus("revoked")

  /** The signature is wrong, or something else is not valid. */
  val Invalid: TrustMarkStatus = TrustMarkStatus("invalid")
}

/** The `reason` why a key was revoked (section 8.7.3). */
type KeyRevocationReason = KeyRevocationReason.T
object KeyRevocationReason extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  val Unspecified: KeyRevocationReason = KeyRevocationReason("unspecified")

  /** Someone else may have the private key. */
  val Compromised: KeyRevocationReason = KeyRevocationReason("compromised")

  /** The key was replaced by another one. */
  val Superseded: KeyRevocationReason = KeyRevocationReason("superseded")
}

/** What a superior requires of the metadata below it (section 6.1): for each entity type, the member of the metadata,
  * and for that the operators with their values. The code that applies a policy is not here.
  */
type MetadataPolicy = Map[EntityType, Map[String, Map[PolicyOperator, JsonValue]]]

/** An operator of a [[MetadataPolicy]] (section 6.1.3.1). A federation can add its own. One that is unknown is ignored,
  * unless `metadata_policy_crit` names it.
  */
type PolicyOperator = PolicyOperator.T
object PolicyOperator extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  /** The member gets this value. With `null`, it is removed. */
  val Value: PolicyOperator = PolicyOperator("value")

  /** These values are added to the list. */
  val Add: PolicyOperator = PolicyOperator("add")

  /** The value of the member if it has none. */
  val Default: PolicyOperator = PolicyOperator("default")

  /** The value must be one of these. */
  val OneOf: PolicyOperator = PolicyOperator("one_of")

  /** Only these values stay in the list. */
  val SubsetOf: PolicyOperator = PolicyOperator("subset_of")

  /** The list must have all of these values. */
  val SupersetOf: PolicyOperator = PolicyOperator("superset_of")

  /** Whether the member must be there. */
  val Essential: PolicyOperator = PolicyOperator("essential")
}

/** A `max_path_length`: how many entities may be between the one that sets it and the last one (section 6.2.1). */
type PathLength = PathLength.T
object PathLength extends RefinedSubtype[Int, Positive0] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A name in the [[NamingConstraints]] (section 6.2.2): a host, or with a leading dot every host below a domain. */
type DomainConstraint = DomainConstraint.T
object DomainConstraint extends RefinedSubtype[String, DomainConstraintText] {
  given CanEqual[T, T] = CanEqual.derived

  extension (constraint: DomainConstraint) {

    /** Whether this host is meant. `.example.com` means `host.example.com` and not `example.com`. Upper and lower case
      * do not matter.
      */
    def allows(host: String): Boolean =
      if (constraint.startsWith("."))
        host.length > constraint.length && host.toLowerCase(Locale.ROOT).endsWith(constraint.toLowerCase(Locale.ROOT))
      else host.equalsIgnoreCase(constraint)
  }
}

/** The `naming_constraints` (section 6.2.2): the hosts that the entities below may have in their names. `excluded` wins
  * over `permitted`.
  */
final case class NamingConstraints(
    permitted: Option[List[DomainConstraint]] = None,
    excluded: Option[List[DomainConstraint]] = None
) derives CanEqual {

  /** Whether this host is allowed (section 6.2.2). `excluded` wins over `permitted`, and without `permitted` every
    * other host is allowed.
    */
  def allows(host: String): Boolean =
    !excluded.exists(_.exists(_.allows(host))) && permitted.forall(_.exists(_.allows(host)))
}

object NamingConstraints {
  given JsonValueCodec[NamingConstraints] = JsonCodecMaker.make(JsonCodecs.config)
}

/** The `constraints` for the entities below (section 6.2).
  *
  * @param maxPathLength
  *   when it is missing, there may be any number of entities in between
  * @param allowedEntityTypes
  *   never has `federation_entity`, which is always allowed. An empty list allows only that one, and when it is
  *   missing, all are allowed
  */
final case class Constraints(
    maxPathLength: Option[PathLength] = None,
    namingConstraints: Option[NamingConstraints] = None,
    allowedEntityTypes: Option[List[EntityType]] = None
) derives CanEqual

object Constraints {
  given JsonValueCodec[Constraints] = JsonCodecMaker.make(JsonCodecs.config)
}

// --- Rules ---

/** Names of letters, digits, `-` and `_`, separated by dots, with or without a dot in front. */
type DomainConstraintText =
  DescribedAs[
    CompiledMatch["\\.?[A-Za-z0-9_-]{1,63}(?:\\.[A-Za-z0-9_-]{1,63})*+"],
    "Should be a host name, or a domain with a dot in front"
  ]
