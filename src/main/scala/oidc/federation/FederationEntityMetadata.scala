package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.jose.JwsAlgorithm
import oauth.registration.Contact

/** The metadata of an entity as a member of a federation, [[EntityType.FederationEntity]] (sections 5.1.1 and 5.2.2).
  * Entities that have others below them must have the fetch and the list endpoint.
  *
  * For the members that end in `AuthMethods` (section 8.8.1), `none` means that anyone may ask, and that is also what a
  * missing one means.
  *
  * @param federationFetchEndpoint
  *   gives the statement about one entity below
  * @param federationListEndpoint
  *   names the entities below
  * @param federationResolveEndpoint
  *   gives the metadata of any entity, already checked
  * @param federationTrustMarkStatusEndpoint
  *   says whether a trust mark is still valid
  * @param federationTrustMarkListEndpoint
  *   names the entities that have a trust mark
  * @param federationTrustMarkEndpoint
  *   gives a trust mark to an entity
  * @param federationHistoricalKeysEndpoint
  *   gives the keys that are no longer used
  * @param endpointAuthSigningAlgValuesSupported
  *   for `private_key_jwt` at these endpoints. Never `none`
  */
final case class FederationEntityMetadata(
    federationFetchEndpoint: Option[HttpsUrl] = None,
    federationListEndpoint: Option[HttpsUrl] = None,
    federationResolveEndpoint: Option[HttpsUrl] = None,
    federationTrustMarkStatusEndpoint: Option[HttpsUrl] = None,
    federationTrustMarkListEndpoint: Option[HttpsUrl] = None,
    federationTrustMarkEndpoint: Option[HttpsUrl] = None,
    federationHistoricalKeysEndpoint: Option[HttpsUrl] = None,
    endpointAuthSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    federationFetchEndpointAuthMethods: Option[List[ClientAuthenticationMethod]] = None,
    federationListEndpointAuthMethods: Option[List[ClientAuthenticationMethod]] = None,
    federationResolveEndpointAuthMethods: Option[List[ClientAuthenticationMethod]] = None,
    federationTrustMarkStatusEndpointAuthMethods: Option[List[ClientAuthenticationMethod]] = None,
    federationTrustMarkListEndpointAuthMethods: Option[List[ClientAuthenticationMethod]] = None,
    federationTrustMarkEndpointAuthMethods: Option[List[ClientAuthenticationMethod]] = None,
    federationHistoricalKeysEndpointAuthMethods: Option[List[ClientAuthenticationMethod]] = None,
    organizationName: Option[DisplayText] = None,
    displayName: Option[DisplayText] = None,
    description: Option[DisplayText] = None,
    keywords: Option[List[DisplayText]] = None,
    contacts: Option[List[Contact]] = None,
    logoUri: Option[WebUrl] = None,
    policyUri: Option[WebUrl] = None,
    informationUri: Option[WebUrl] = None,
    organizationUri: Option[WebUrl] = None
) derives CanEqual

object FederationEntityMetadata {
  given JsonValueCodec[FederationEntityMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}
