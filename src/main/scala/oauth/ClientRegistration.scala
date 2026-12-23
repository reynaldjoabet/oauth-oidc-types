package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given
import JsonCodecs.given
import java.time.Instant

// RFC 7591, OAuth 2.0 Dynamic Client Registration Protocol, and RFC 7592, its management protocol.

/** A `software_id` (RFC 7591 section 2), the same for every installation of a client. */
type SoftwareId = SoftwareId.T
object SoftwareId extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `software_version` (RFC 7591 section 2). Only compared for equality. */
type SoftwareVersion = SoftwareVersion.T
object SoftwareVersion extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One of the `contacts` (RFC 7591 section 2): a way to reach those responsible, usually an e-mail address. */
type Contact = Contact.T
object Contact extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `registration_access_token` (RFC 7592 section 3), with which a client changes its own registration. */
final class RegistrationAccessToken private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object RegistrationAccessToken
    extends CredentialCompanion[RegistrationAccessToken, VisibleAscii](new RegistrationAccessToken(_))

/** What a client says about itself when it is registered (RFC 7591 section 2), with the members other OAuth
  * specifications add. Those of OpenID Connect are in `oidc.OpenIdClientMetadata`.
  */
final case class ClientMetadata(
    // RFC 7591 section 2
    redirectUris: Option[List[RedirectUri]] = None,
    // When it is missing: client_secret_basic
    tokenEndpointAuthMethod: Option[ClientAuthenticationMethod] = None,
    // When it is missing: authorization_code
    grantTypes: Option[List[GrantType]] = None,
    // When it is missing: code
    responseTypes: Option[List[ResponseType]] = None,
    clientName: Option[DisplayText] = None,
    clientUri: Option[WebUrl] = None,
    logoUri: Option[WebUrl] = None,
    scope: Option[Scope] = None,
    contacts: Option[List[Contact]] = None,
    tosUri: Option[WebUrl] = None,
    policyUri: Option[WebUrl] = None,
    // Not both of these two
    jwksUri: Option[HttpsUrl] = None,
    jwks: Option[JsonObject] = None,
    softwareId: Option[SoftwareId] = None,
    softwareVersion: Option[SoftwareVersion] = None,
    softwareStatement: Option[SignedJwt] = None,
    // RFC 8705 sections 2.1.2 and 3.4; at most one of the five
    tlsClientAuthSubjectDn: Option[String] = None,
    tlsClientAuthSanDns: Option[String] = None,
    tlsClientAuthSanUri: Option[String] = None,
    tlsClientAuthSanIp: Option[String] = None,
    tlsClientAuthSanEmail: Option[String] = None,
    tlsClientCertificateBoundAccessTokens: Option[Boolean] = None,
    // RFC 9101 section 10.5
    requireSignedRequestObject: Option[Boolean] = None,
    // RFC 9126 section 6
    requirePushedAuthorizationRequests: Option[Boolean] = None,
    // RFC 9396 section 10
    authorizationDetailsTypes: Option[List[AuthorizationDetailType]] = None,
    // RFC 9449 section 5.2
    dpopBoundAccessTokens: Option[Boolean] = None,
    // RFC 9701 section 6
    introspectionSignedResponseAlg: Option[JwsAlgorithm] = None,
    introspectionEncryptedResponseAlg: Option[JweAlgorithm] = None,
    introspectionEncryptedResponseEnc: Option[JweEncryption] = None,
    // JWT Secured Authorization Response Mode (JARM) section 3
    authorizationSignedResponseAlg: Option[JwsAlgorithm] = None,
    authorizationEncryptedResponseAlg: Option[JweAlgorithm] = None,
    authorizationEncryptedResponseEnc: Option[JweEncryption] = None,
    // FAPI 2.0 Security Profile section 5.2.2.1.1
    useMtlsEndpointAliases: Option[Boolean] = None
) derives CanEqual

object ClientMetadata {
  given JsonValueCodec[ClientMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}

/** What the server adds when it registers a client (RFC 7591 section 3.2.1, RFC 7592 section 3). */
final case class ClientInformation(
    clientId: ClientId,
    clientSecret: Option[ClientSecret] = None,
    clientIdIssuedAt: Option[Instant] = None,
    // Required with a client secret. 1970-01-01T00:00:00Z means that the secret does not expire.
    clientSecretExpiresAt: Option[Instant] = None,
    registrationAccessToken: Option[RegistrationAccessToken] = None,
    registrationClientUri: Option[HttpsUrl] = None
) derives CanEqual

object ClientInformation {
  given JsonValueCodec[ClientInformation] = JsonCodecMaker.make(JsonCodecs.config)
}

/** The answer to a registration (RFC 7591 section 3.2.1): one JSON object with both. */
final case class ClientRegistrationResponse(client: ClientInformation, metadata: ClientMetadata) derives CanEqual

object ClientRegistrationResponse {
  given JsonValueCodec[ClientRegistrationResponse] =
    JsonCodecs.merged(ClientRegistrationResponse.apply)(response => (response.client, response.metadata))
}
