package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// The refined types of the package and the credentials of RFC 6749, by specification, and after them the rules that the
// types here and in the other files are made of. Top-level definitions, which replace the package object of Scala 2.
// Documents and the other credentials are in files of their own, and topics such as DPoP in packages of their own. A rule
// that only one of those packages uses is there.

// RFC 6749, The OAuth 2.0 Authorization Framework. Its appendix A gives the characters of each value. It allows an empty
// client id, client secret, user name and password; refusing those is our own rule.

/** A `client_id` (appendix A.1). */
type ClientId = ClientId.T
object ClientId extends RefinedSubtype[String, MaxLength[255] & VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `client_secret` (appendix A.2). */
final class ClientSecret private (value: String :| SecretText) extends Credential[SecretText](value)
object ClientSecret extends CredentialCompanion[ClientSecret, SecretText](new ClientSecret(_))

/** A `redirect_uri`: an absolute URI without a fragment (section 3.1.2). Refusing the schemes that a browser runs as
  * code is our own rule.
  */
type RedirectUri = RedirectUri.T
object RedirectUri
    extends RefinedSubtype[
      String,
      MaxLength[4000] & AbsoluteUri &
        DescribedAs[Not[
          Match["(?i)(?:javascript|data|vbscript):.*"]
        ], "Should not be a javascript, data or vbscript URI"]
    ] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `state` of an authorization request (appendix A.5). */
type State = State.T
object State extends RefinedSubtype[String, MaxLength[4000] & VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `error` code (appendix A.7). The list is open: extensions register their own, and any well-formed code can arrive
  * from another server. Those of OpenID Connect are in `oidc.OidcErrorCode`.
  */
type ErrorCode = ErrorCode.T
object ErrorCode extends RefinedSubtype[String, UnquotedAsciiWithSpaces] {
  given CanEqual[T, T] = CanEqual.derived

  // Authorization and token endpoints: RFC 6749 sections 4.1.2.1 and 5.2

  /** A parameter is missing, wrong or sent twice, or the request is malformed in another way. Status 400. */
  val InvalidRequest: ErrorCode = ErrorCode("invalid_request")

  /** The client is known, but may not use this grant type or response type. */
  val UnauthorizedClient: ErrorCode = ErrorCode("unauthorized_client")

  /** The scope is unknown, malformed, or more than the user granted. */
  val InvalidScope: ErrorCode = ErrorCode("invalid_scope")

  // Authorization endpoint: RFC 6749 section 4.1.2.1. A device login can be denied as well (RFC 8628 section 3.5)

  /** The user or the server said no. */
  val AccessDenied: ErrorCode = ErrorCode("access_denied")

  /** The server does not offer this `response_type`. */
  val UnsupportedResponseType: ErrorCode = ErrorCode("unsupported_response_type")

  /** Something unexpected went wrong. It replaces status 500, which a redirect cannot carry. */
  val ServerError: ErrorCode = ErrorCode("server_error")

  /** The server is overloaded or being maintained. It replaces status 503, which a redirect cannot carry. */
  val TemporarilyUnavailable: ErrorCode = ErrorCode("temporarily_unavailable")

  // Token endpoint: RFC 6749 section 5.2

  /** The client is unknown or did not prove who it is. Status 401 is allowed, and required with `WWW-Authenticate` if
    * the client used the `Authorization` header.
    */
  val InvalidClient: ErrorCode = ErrorCode("invalid_client")

  /** The code, refresh token or other grant is wrong, expired, revoked, or was issued to another client or for another
    * redirect URI.
    */
  val InvalidGrant: ErrorCode = ErrorCode("invalid_grant")

  /** The server does not offer this `grant_type`. */
  val UnsupportedGrantType: ErrorCode = ErrorCode("unsupported_grant_type")

  // Protected resources: RFC 6750 section 3.1

  /** The access token is expired, revoked, malformed or otherwise not valid. Status 401. The client may get a new one
    * and try again.
    */
  val InvalidToken: ErrorCode = ErrorCode("invalid_token")

  /** The access token is valid, but its scope is not enough. Status 403. */
  val InsufficientScope: ErrorCode = ErrorCode("insufficient_scope")

  // Revocation: RFC 7009 section 2.2.1

  /** The server cannot revoke tokens of this type. */
  val UnsupportedTokenType: ErrorCode = ErrorCode("unsupported_token_type")

  // Client registration: RFC 7591 section 3.2.2

  /** One of the `redirect_uris` is not accepted. */
  val InvalidRedirectUri: ErrorCode = ErrorCode("invalid_redirect_uri")

  /** Another member of the metadata is not accepted. */
  val InvalidClientMetadata: ErrorCode = ErrorCode("invalid_client_metadata")

  /** The software statement is not valid. */
  val InvalidSoftwareStatement: ErrorCode = ErrorCode("invalid_software_statement")

  /** The software statement is valid, but this server does not approve it. */
  val UnapprovedSoftwareStatement: ErrorCode = ErrorCode("unapproved_software_statement")

  // Device login: RFC 8628 section 3.5

  /** The user has not finished yet. The client waits for the interval and asks again. */
  val AuthorizationPending: ErrorCode = ErrorCode("authorization_pending")

  /** Like [[AuthorizationPending]], but from now on the client waits 5 seconds longer each time. */
  val SlowDown: ErrorCode = ErrorCode("slow_down")

  /** The device code has expired, or with CIBA the `auth_req_id`. The client has to start again. */
  val ExpiredToken: ErrorCode = ErrorCode("expired_token")

  // RFC 8707 section 2

  /** The `resource` is missing, unknown or malformed. */
  val InvalidTarget: ErrorCode = ErrorCode("invalid_target")

  // RFC 9396 section 5

  /** An entry of `authorization_details` has an unknown type, or fields that are missing, unknown or wrong for its
    * type.
    */
  val InvalidAuthorizationDetails: ErrorCode = ErrorCode("invalid_authorization_details")

  // RFC 9449 sections 5 and 8

  /** The DPoP proof is not valid. */
  val InvalidDpopProof: ErrorCode = ErrorCode("invalid_dpop_proof")

  /** The proof needs the nonce from the `DPoP-Nonce` header of this answer. The client makes a new proof with it and
    * tries again.
    */
  val UseDpopNonce: ErrorCode = ErrorCode("use_dpop_nonce")

  // RFC 9470 section 3

  /** The token is valid, but the user has to sign in more recently or with a stronger method. `acr_values` and
    * `max_age` of the challenge say which.
    */
  val InsufficientUserAuthentication: ErrorCode = ErrorCode("insufficient_user_authentication")

  // RFC 9200 section 5.8.3

  /** The API cannot use the key that the client sent. */
  val UnsupportedPopKey: ErrorCode = ErrorCode("unsupported_pop_key")

  /** The client and the API have no [[AceProfile]] in common. */
  val IncompatibleAceProfiles: ErrorCode = ErrorCode("incompatible_ace_profiles")

  // User-Managed Access (UMA) 2.0 Grant section 3.3.6

  /** The server needs more claims, or has to see the user. The answer has a new permission ticket. Status 403. */
  val NeedInfo: ErrorCode = ErrorCode("need_info")

  /** The client may not have these permissions. Status 403. */
  val RequestDenied: ErrorCode = ErrorCode("request_denied")

  /** The owner of the resource has to decide first. The client asks again later with the new ticket. Status 403. */
  val RequestSubmitted: ErrorCode = ErrorCode("request_submitted")

  // Grant Management for OAuth 2.0 section 5.4, a draft

  /** The `grant_id` is unknown or malformed, or belongs to another user. */
  val InvalidGrantId: ErrorCode = ErrorCode("invalid_grant_id")

  // Attestation-Based Client Authentication section 7.4, a draft

  /** The proof of the attestation needs the challenge from the `OAuth-Client-Attestation-Challenge` header of this
    * answer.
    */
  val UseAttestationChallenge: ErrorCode = ErrorCode("use_attestation_challenge")

  /** The attestation is too old. The client gets a new one from whoever issued it. */
  val UseFreshAttestation: ErrorCode = ErrorCode("use_fresh_attestation")

  /** The attestation or its proof is not valid, or they do not have the same key. More exact than [[InvalidClient]]. */
  val InvalidClientAttestation: ErrorCode = ErrorCode("invalid_client_attestation")
}

/** An authorization `code` (appendix A.11). */
final class AuthorizationCode private (value: String :| SecretText) extends Credential[SecretText](value)
object AuthorizationCode extends CredentialCompanion[AuthorizationCode, SecretText](new AuthorizationCode(_))

/** An `access_token` (appendix A.12). */
final class AccessToken private (value: String :| TokenText) extends Credential[TokenText](value)
object AccessToken extends CredentialCompanion[AccessToken, TokenText](new AccessToken(_))

/** The `username` of the password grant (appendix A.15). */
type Username = Username.T
object Username extends RefinedSubtype[String, MaxLength[255] & OneLine] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `password` of the password grant (appendix A.16). */
final class Password private (value: String :| PasswordText) extends Credential[PasswordText](value)
object Password extends CredentialCompanion[Password, PasswordText](new Password(_))

/** A `refresh_token` (appendix A.17). */
final class RefreshToken private (value: String :| TokenText) extends Credential[TokenText](value)
object RefreshToken extends CredentialCompanion[RefreshToken, TokenText](new RefreshToken(_))

/** A `grant_type` (appendix A.10): a name, or a URI for an extension. */
type GrantType = GrantType.T
object GrantType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6749

  /** The user signs in at the server, and the client exchanges the code it gets for tokens. The usual choice when there
    * is a user.
    */
  val AuthorizationCode: GrantType = GrantType("authorization_code")

  /** A new access token without the user, for a [[RefreshToken]] from an earlier response. */
  val RefreshToken: GrantType = GrantType("refresh_token")

  /** A token for the client itself, without a user. */
  val ClientCredentials: GrantType = GrantType("client_credentials")

  /** The client sends the user's password. RFC 9700 section 2.4 forbids it. */
  val Password: GrantType = GrantType("password")

  /** The authorization endpoint returns the tokens. It appears only in metadata and is never sent to the token
    * endpoint. RFC 9700 section 2.1.2 advises against it.
    */
  val Implicit: GrantType = GrantType("implicit")

  // RFC 7523 section 2.1

  /** A signed JWT is exchanged for an access token. */
  val JwtBearer: GrantType = GrantType("urn:ietf:params:oauth:grant-type:jwt-bearer")

  // RFC 7522 section 2.1

  /** A SAML 2.0 assertion is exchanged for an access token. */
  val Saml2Bearer: GrantType = GrantType("urn:ietf:params:oauth:grant-type:saml2-bearer")

  // RFC 8628 section 3.4

  /** The user signs in on another device, for a client without a browser or keyboard. The client keeps asking with its
    * [[oauth.device.DeviceCode]].
    */
  val DeviceCode: GrantType = GrantType("urn:ietf:params:oauth:grant-type:device_code")

  // RFC 8693 section 2.1

  /** One token is exchanged for another, for example to call the next API on behalf of the user. */
  val TokenExchange: GrantType = GrantType("urn:ietf:params:oauth:grant-type:token-exchange")

  // OpenID Connect CIBA section 4

  /** The client starts the login, and the user confirms it on another device. */
  val Ciba: GrantType = GrantType("urn:openid:params:grant-type:ciba")

  // User-Managed Access (UMA) 2.0 Grant section 3.3.1

  /** A permission ticket is exchanged for a token to a resource that someone else owns. */
  val UmaTicket: GrantType = GrantType("urn:ietf:params:oauth:grant-type:uma-ticket")

  // OpenID for Verifiable Credential Issuance section 4.1.1

  /** The user was already checked before the wallet asks for the credential. */
  val PreAuthorizedCode: GrantType = GrantType("urn:ietf:params:oauth:grant-type:pre-authorized_code")
}

/** A `token_type` (appendix A.13), which says how to use an access token. Compare with [[TokenType.sameAs]]: `bearer`
  * and `Bearer` are the same type.
  */
type TokenType = TokenType.T
object TokenType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6750

  /** Whoever has the token can use it. */
  val Bearer: TokenType = TokenType("Bearer")

  // RFC 9449

  /** The token works only with a [[oauth.dpop.DpopProof]] made with the key it is bound to. */
  val DPoP: TokenType = TokenType("DPoP")

  // RFC 8693 section 2.2.1

  /** The issued token is not an access token, so this says nothing about how to use it. */
  val NotApplicable: TokenType = TokenType("N_A")

  // RFC 9200 section 8.6

  /** The token works only for the holder of the key in its [[oauth.jose.Confirmation]]. */
  val PoP: TokenType = TokenType("PoP")

  extension (tokenType: TokenType) {

    /** Whether both are the same type. Upper and lower case do not matter (RFC 6749 section 5.1). */
    def sameAs(other: TokenType): Boolean = tokenType.equalsIgnoreCase(other)
  }
}

/** An `error_description` (appendix A.8), for the developer of the client and not for its user. */
type ErrorDescription = ErrorDescription.T
object ErrorDescription extends RefinedSubtype[String, UnquotedAsciiWithSpaces] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A length of time in whole seconds, such as `expires_in` (appendix A.14) or `max_age`. */
type Seconds = Seconds.T
object Seconds extends RefinedSubtype[Long, Positive0] {
  given CanEqual[T, T] = CanEqual.derived
}

// How the user signed in. The claims come from OpenID Connect, and RFC 9068 and RFC 9470 use them in access tokens.

/** An authentication context class, `acr` (OpenID Connect Core section 2). It has no white space, because `acr_values`
  * is a list separated by spaces (section 3.1.2.1).
  */
type Acr = Acr.T
object Acr extends RefinedSubtype[String, DescribedAs[Match["\\S+"], "Should not be empty or contain white space"]] {
  given CanEqual[T, T] = CanEqual.derived

  // OpenID Connect Extended Authentication Profile (EAP) ACR Values section 2

  /** The user signed in with a method that a fake login page cannot abuse. */
  val PhishingResistant: Acr = Acr("phr")

  /** The same, with a key that hardware protects. */
  val PhishingResistantHardwareProtected: Acr = Acr("phrh")
}

/** An authentication method, one of the `amr` (OpenID Connect Core section 2; RFC 8176). IANA keeps the list. */
type Amr = Amr.T
object Amr extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 8176 section 2
  val Face: Amr              = Amr("face")
  val Fingerprint: Amr       = Amr("fpt")
  val Location: Amr          = Amr("geo")
  val HardwareKey: Amr       = Amr("hwk")
  val Iris: Amr              = Amr("iris")
  val KnowledgeQuestion: Amr = Amr("kba")
  val MultipleChannels: Amr  = Amr("mca")
  val MultipleFactors: Amr   = Amr("mfa")
  val OneTimePassword: Amr   = Amr("otp")
  val Pin: Amr               = Amr("pin")
  val Password: Amr          = Amr("pwd")
  val RiskBased: Amr         = Amr("rba")
  val Retina: Amr            = Amr("retina")
  val SmartCard: Amr         = Amr("sc")
  val Sms: Amr               = Amr("sms")
  val SoftwareKey: Amr       = Amr("swk")
  val Telephone: Amr         = Amr("tel")
  val UserPresence: Amr      = Amr("user")
  val Voice: Amr             = Amr("vbm")
  val WindowsIntegrated: Amr = Amr("wia")
  // OpenID Connect Extended Authentication Profile (EAP) ACR Values
  val ProofOfPossession: Amr = Amr("pop")
}

// RFC 8414 section 2 and RFC 9207.

/** The issuer identifier of an authorization server: an https URL without query or fragment. Compared as text,
  * character by character (RFC 9207 section 2.4), so it is kept as it was written.
  */
type Issuer = Issuer.T
object Issuer extends RefinedSubtype[String, IssuerText] {
  given CanEqual[T, T] = CanEqual.derived
}

// How a client proves who it is: RFC 7591 section 2, RFC 7521, RFC 7523 and RFC 8705.

/** A `token_endpoint_auth_method`. IANA keeps the list. */
type ClientAuthenticationMethod = ClientAuthenticationMethod.T
object ClientAuthenticationMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7591 section 2

  /** The client has no secret and does not authenticate, such as an app or a page in the browser. */
  val Public: ClientAuthenticationMethod = ClientAuthenticationMethod("none")

  /** The client id and secret are in the `Authorization: Basic` header. The default when metadata names no method.
    */
  val ClientSecretBasic: ClientAuthenticationMethod = ClientAuthenticationMethod("client_secret_basic")

  /** The client id and secret are in the body of the request. */
  val ClientSecretPost: ClientAuthenticationMethod = ClientAuthenticationMethod("client_secret_post")

  // OpenID Connect Core section 9

  /** A [[ClientAssertion]] signed with the client secret (HMAC). The secret itself is not sent. */
  val ClientSecretJwt: ClientAuthenticationMethod = ClientAuthenticationMethod("client_secret_jwt")

  /** A [[ClientAssertion]] signed with the private key of the client. The server has only the public key. */
  val PrivateKeyJwt: ClientAuthenticationMethod = ClientAuthenticationMethod("private_key_jwt")

  // RFC 8705 sections 2.1.1 and 2.2.1

  /** A client certificate (mutual TLS) from an authority the server trusts, with the subject that the client
    * registered.
    */
  val TlsClientAuth: ClientAuthenticationMethod = ClientAuthenticationMethod("tls_client_auth")

  /** A client certificate (mutual TLS) that is one of those the client registered. No authority is involved. */
  val SelfSignedTlsClientAuth: ClientAuthenticationMethod = ClientAuthenticationMethod("self_signed_tls_client_auth")

  // Attestation-Based Client Authentication sections 15.6 and 15.7, a draft

  /** An [[oauth.attestation.ClientAttestation]] with a proof of its key. For an app that was installed on many devices
    * and cannot keep a secret of its own.
    */
  val AttestJwtClientAuth: ClientAuthenticationMethod = ClientAuthenticationMethod("attest_jwt_client_auth")

  /** The same, where the DPoP proof of the request also proves the key of the attestation. */
  val AttestJwtClientAuthDpop: ClientAuthenticationMethod = ClientAuthenticationMethod("attest_jwt_client_auth_dpop")

  // SPIFFE Client Authentication section 4, a draft

  /** A [[ClientAssertion]] that the SPIFFE server of the workload issued, with [[ClientAssertionType.JwtSpiffe]]. */
  val SpiffeJwt: ClientAuthenticationMethod = ClientAuthenticationMethod("spiffe_jwt")

  /** A client certificate (mutual TLS) that holds a SPIFFE ID. */
  val SpiffeX509: ClientAuthenticationMethod = ClientAuthenticationMethod("spiffe_x509")

  /** A workload identity token, sent and proved like an [[oauth.attestation.ClientAttestation]]. */
  val SpiffeWit: ClientAuthenticationMethod = ClientAuthenticationMethod("spiffe_wit")

  private val clientSecret: Set[ClientAuthenticationMethod] = Set(ClientSecretBasic, ClientSecretPost, ClientSecretJwt)
  private val assertion: Set[ClientAuthenticationMethod]    = Set(ClientSecretJwt, PrivateKeyJwt, SpiffeJwt)
  private val certificate: Set[ClientAuthenticationMethod]  = Set(TlsClientAuth, SelfSignedTlsClientAuth, SpiffeX509)

  // Each is false for a method that has no constant here.
  extension (method: ClientAuthenticationMethod) {

    /** Whether the client needs a [[ClientSecret]], so the server has to issue one. */
    def usesClientSecret: Boolean = clientSecret.contains(method)

    /** Whether the client sends a [[ClientAssertion]]. Then `token_endpoint_auth_signing_alg` applies. */
    def usesAssertion: Boolean = assertion.contains(method)

    /** Whether the client proves who it is with a certificate (mutual TLS). */
    def usesCertificate: Boolean = certificate.contains(method)
  }
}

/** A `client_assertion_type`: an absolute URI (RFC 7521 section 4.2). */
type ClientAssertionType = ClientAssertionType.T
object ClientAssertionType extends RefinedSubtype[String, AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7523 section 2.2
  val JwtBearer: ClientAssertionType = ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
  // RFC 7522 section 2.2
  val Saml2Bearer: ClientAssertionType = ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:saml2-bearer")
  // SPIFFE Client Authentication section 3.2, a draft
  val JwtSpiffe: ClientAssertionType = ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:jwt-spiffe")
}

// A name that several specifications use.

/** A name for people to read, such as `resource_name` or `client_name`. Another party can choose it, so escape it
  * before showing it on a page.
  */
type DisplayText = DisplayText.T
object DisplayText extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

// RFC 9101, The OAuth 2.0 Authorization Framework: JWT-Secured Authorization Request (JAR).

/** A `request`: the parameters of an authorization request in a signed or encrypted JWT (section 2.1). */
type RequestObject = RequestObject.T
object RequestObject extends RefinedSubtype[String, JwtText] {
  given CanEqual[T, T] = CanEqual.derived
}

// RFC 8707, Resource Indicators for OAuth 2.0.

/** A `resource`: an absolute URI without a fragment (section 2). */
type ResourceUri = ResourceUri.T
object ResourceUri extends RefinedSubtype[String, MaxLength[4000] & AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived
}

// The names in a `response_type`, and how the response is sent. ResponseType is in ResponseType.scala.

/** One name in a `response_type`: a `response-name` (RFC 6749 appendix A.3). */
type ResponseName = ResponseName.T
object ResponseName
    extends RefinedSubtype[String, DescribedAs[Match[
      "[A-Za-z0-9_]+"
    ], "Should be letters, digits or '_', and not empty"]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6749 section 3.1.1

  /** An [[AuthorizationCode]], to exchange for tokens. */
  val Code: ResponseName = ResponseName("code")

  /** An [[AccessToken]] directly from the authorization endpoint. */
  val Token: ResponseName = ResponseName("token")

  // OAuth 2.0 Multiple Response Type Encoding Practices

  /** An ID token directly from the authorization endpoint. */
  val IdToken: ResponseName = ResponseName("id_token")

  /** Neither a code nor a token: the server only records that the user agreed. */
  val NoResponse: ResponseName = ResponseName("none")

  // OpenID for Verifiable Presentations section 8

  /** A presentation from a wallet. */
  val VpToken: ResponseName = ResponseName("vp_token")
}

/** A `response_mode`: how the authorization response reaches the client. */
type ResponseMode = ResponseMode.T
object ResponseMode extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // OAuth 2.0 Multiple Response Type Encoding Practices section 2.1

  /** In the query of the redirect URI. Forbidden for response types that return a token, because URLs end up in logs
    * and `Referer` headers.
    */
  val Query: ResponseMode = ResponseMode("query")

  /** In the fragment of the redirect URI, which the browser does not send to the server. */
  val Fragment: ResponseMode = ResponseMode("fragment")

  // OAuth 2.0 Form Post Response Mode

  /** In a form that the browser sends to the redirect URI with POST. */
  val FormPost: ResponseMode = ResponseMode("form_post")

  // JWT Secured Authorization Response Mode (JARM) section 2.3

  /** In a JWT, in the default way for the response type. */
  val Jwt: ResponseMode = ResponseMode("jwt")

  /** In a JWT in the query. If the response type returns a token, the JWT must be encrypted (section 2.3.1). */
  val QueryJwt: ResponseMode = ResponseMode("query.jwt")

  /** In a JWT in the fragment. */
  val FragmentJwt: ResponseMode = ResponseMode("fragment.jwt")

  /** In a JWT in a form sent with POST. */
  val FormPostJwt: ResponseMode = ResponseMode("form_post.jwt")

  // OpenID for Verifiable Presentations section 8 and appendix A

  /** The wallet sends the response to the `response_uri` with POST, without a redirect. */
  val DirectPost: ResponseMode = ResponseMode("direct_post")

  /** The same, in an encrypted JWT. */
  val DirectPostJwt: ResponseMode = ResponseMode("direct_post.jwt")

  /** Through the Digital Credentials API of the browser. */
  val DcApi: ResponseMode = ResponseMode("dc_api")

  /** The same, in an encrypted JWT. */
  val DcApiJwt: ResponseMode = ResponseMode("dc_api.jwt")

  private val jwt: Set[ResponseMode] = Set(Jwt, QueryJwt, FragmentJwt, FormPostJwt, DirectPostJwt, DcApiJwt)

  extension (mode: ResponseMode) {

    /** Whether the response is one parameter, `response`, whose JWT holds the others. False for a mode that has no
      * constant here.
      */
    def usesJwt: Boolean = jwt.contains(mode)
  }
}

// RFC 9396, OAuth 2.0 Rich Authorization Requests.

/** The `type` of an `authorization_details` entry (section 2), such as `payment_initiation` or a URI. */
type AuthorizationDetailType = AuthorizationDetailType.T
object AuthorizationDetailType extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

// The items of a `scope`. Scope is in Scope.scala.

/** One scope, a `scope-token` (RFC 6749 section 3.3). */
type ScopeToken = ScopeToken.T
object ScopeToken extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // Those of OpenID Connect are in oidc.StandardScope

  // RFC 7635 section 3

  /** Lets a client use a STUN or TURN server, which helps two devices to connect through a firewall. */
  val Stun: ScopeToken = ScopeToken("stun")

  // User-Managed Access (UMA) 2.0 Federated Authorization section 1.2

  /** Lets an API register resources and ask for permission tickets, on behalf of the resource owner. */
  val UmaProtection: ScopeToken = ScopeToken("uma_protection")

  // Grant Management for OAuth 2.0 section 6.1, a draft

  /** Lets a client ask for the status of its grants. */
  val GrantManagementQuery: ScopeToken = ScopeToken("grant_management_query")

  /** Lets a client revoke its grants. */
  val GrantManagementRevoke: ScopeToken = ScopeToken("grant_management_revoke")

  // CAEP Interoperability Profile 1.0 section 2.7.3, a draft. Names that start with `ssf.` are reserved for the Shared
  // Signals Framework

  /** Lets a receiver of security events read the settings and the status of its stream. */
  val SsfRead: ScopeToken = ScopeToken("ssf.read")

  /** All that [[SsfRead]] allows, and also creating, deleting and verifying a stream. */
  val SsfManage: ScopeToken = ScopeToken("ssf.manage")
}

// RFC 8693, OAuth 2.0 Token Exchange. Its response is a [[TokenResponse]] with an `issued_token_type`.

/** What kind of token something is, such as `subject_token_type`: a URI (section 3). */
type TokenTypeId = TokenTypeId.T
object TokenTypeId extends RefinedSubtype[String, AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived

  /** An access token of the server that is asked. It may be a JWT, but the client does not need to know. */
  val AccessToken: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:access_token")

  /** A refresh token of the server that is asked. */
  val RefreshToken: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:refresh_token")

  /** An ID token of OpenID Connect. */
  val IdToken: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:id_token")

  /** A SAML 1.1 assertion as base64url text. */
  val Saml1: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:saml1")

  /** A SAML 2.0 assertion as base64url text. */
  val Saml2: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:saml2")

  /** Any JWT. For a normal access token, which may also be a JWT, use [[AccessToken]]. */
  val Jwt: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:jwt")

  // OpenID Connect Native SSO for Mobile Apps 1.0 section 4.1, a draft

  /** An `oidc.nativesso.DeviceSecret`, sent as the `actor_token`. */
  val DeviceSecret: TokenTypeId = TokenTypeId("urn:openid:params:token-type:device-secret")
}

// RFC 6749 section 5.2, the page about an error in an ErrorResponse.

/** An `error_uri` (RFC 6749 appendix A.9), a page about the error. The RFC also allows a relative one; an absolute http
  * or https URL is our own rule.
  */
type ErrorUri = ErrorUri.T
object ErrorUri extends RefinedSubtype[String, WebText] {
  given CanEqual[T, T] = CanEqual.derived
}

// RFC 7009, OAuth 2.0 Token Revocation. RFC 7662 (introspection) uses the hint as well.

/** A `token_type_hint` (section 2.1). A server may ignore it. IANA keeps the list. */
type TokenTypeHint = TokenTypeHint.T
object TokenTypeHint extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val AccessToken: TokenTypeHint  = TokenTypeHint("access_token")
  val RefreshToken: TokenTypeHint = TokenTypeHint("refresh_token")
  // User-Managed Access (UMA) 2.0 Grant section 3.7
  val PersistedClaimsToken: TokenTypeHint = TokenTypeHint("pct")
}

// The URLs that several specifications use.

/** An https URL with a host and no fragment, such as an endpoint or a `jwks_uri`. */
type HttpsUrl = HttpsUrl.T
object HttpsUrl extends RefinedSubtype[String, HttpsText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The address of a page or a picture for people: http or https, with an optional fragment. */
type WebUrl = WebUrl.T
object WebUrl extends RefinedSubtype[String, WebText] {
  given CanEqual[T, T] = CanEqual.derived
}

// Values of specifications that extend several of the documents.

/** A `request_uri_method` (OpenID for Verifiable Presentations section 5.1). Case-sensitive. */
type RequestUriMethod = RequestUriMethod.T
object RequestUriMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Get: RequestUriMethod  = RequestUriMethod("get")
  val Post: RequestUriMethod = RequestUriMethod("post")
}

/** An `ace_profile`: how a constrained device and an API protect their messages (RFC 9200 section 5.8.4.3). IANA keeps
  * the list.
  */
type AceProfile = AceProfile.T
object AceProfile extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 9202
  val CoapDtls: AceProfile = AceProfile("coap_dtls")
  // RFC 9203
  val CoapOscore: AceProfile = AceProfile("coap_oscore")
  // RFC 9431
  val MqttTls: AceProfile = AceProfile("mqtt_tls")
}

/** A `vot`: how sure the server is of who the user is, such as `P1.Cc.Ac` (RFC 8485 section 3). Only that it is not
  * empty is checked.
  */
type VectorOfTrust = VectorOfTrust.T
object VectorOfTrust extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The status of a token in a Token Status List, approved as an RFC. 3 and 12 to 15 are for the application. */
type TokenStatus = TokenStatus.T
object TokenStatus extends RefinedSubtype[Int, Positive0] {
  given CanEqual[T, T] = CanEqual.derived

  /** The token can be used. */
  val Valid: TokenStatus = TokenStatus(0)

  /** The token is revoked. */
  val Invalid: TokenStatus = TokenStatus(1)

  /** The token cannot be used for now. This can change back. */
  val Suspended: TokenStatus = TokenStatus(2)
}

// --- Rules ---

// The rules that several types share, with the names the RFCs give them where there is one.

// The specifications give most values no longest length. The limits here are our own rule, taken from the defaults of
// Keycloak (commit 7557281) and Duende IdentityServer (commit b40bb61). Where both have one, it is the larger. A type
// without a limit has none in either, or only one that values of other servers can exceed.
//
// - 255: Keycloak's columns for a client id and the id of a revoked token, its user profile, and its `login_hint`
// - 512: Keycloak's `request_uri`
// - 4000: Keycloak's other request parameters, and Duende's DPoP proof
// - 51200: Duende's JWT. Keycloak has 20000 for tokens in a request

/** A secret or code that a client sends. */
type SecretText = MaxLength[4000] & VisibleAscii

/** The `password` of RFC 6749 appendix A.16. */
type PasswordText = MaxLength[4000] & OneLine

/** A token of any kind. */
type TokenText = MaxLength[51200] & VisibleAscii

/** A JWT that is sent as a token. */
type JwtText = MaxLength[51200] & CompactJwt

/** A `request_uri`. */
type RequestUriText = MaxLength[512] & UriText

/** The random part of a `request_uri`: with its prefix of 34 characters, it still fits in [[RequestUriText]]. */
type RequestUriReferenceText = MaxLength[478] & Base64UrlText

/** `1*VSCHAR` of RFC 6749 appendix A: printable ASCII and spaces. */
type VisibleAscii = DescribedAs[Match["[\\x20-\\x7E]+"], "Should be printable ASCII, and not empty"]

/** `1*NQCHAR` of RFC 6749 appendix A. */
type UnquotedAscii =
  DescribedAs[
    Match["[\\x21\\x23-\\x5B\\x5D-\\x7E]+"],
    "Should be printable ASCII without spaces, quotes or backslashes, and not empty"
  ]

/** `1*NQSCHAR` of RFC 6749 appendix A. */
type UnquotedAsciiWithSpaces =
  DescribedAs[
    Match["[\\x20\\x21\\x23-\\x5B\\x5D-\\x7E]+"],
    "Should be printable ASCII without quotes or backslashes, and not empty"
  ]

/** `1*UNICODECHARNOCRLF` of RFC 6749 appendix A: any text on one line, without control characters below U+0080. */
type OneLine =
  DescribedAs[
    Match["[\\x09\\x20-\\x7E\\x{80}-\\x{D7FF}\\x{E000}-\\x{FFFD}\\x{10000}-\\x{10FFFF}]+"],
    "Should be one line of text, and not empty"
  ]

/** Base64url without padding (RFC 7515 section 2). One character left over after groups of four cannot be the end of
  * any bytes. `*+` keeps the regex from using the stack for each group, so long text is safe.
  */
type Base64UrlText =
  DescribedAs[
    Match["(?=.)(?:[A-Za-z0-9_-]{4})*+(?:[A-Za-z0-9_-]{2,3})?"],
    "Should be base64url without padding, and not empty"
  ]

/** An absolute URI without a fragment: `absolute-URI` of RFC 3986 section 4.3. It checks the characters, and that an
  * http or https URI has a host (RFC 9110 section 4.2), but not where in the URI each character is. Nothing after the
  * scheme, as in `a:`, is refused: that is our own rule.
  */
type AbsoluteUri =
  DescribedAs[
    Match["(?i)(?!https?:(?!//[^/?@:]))[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an absolute URI without a fragment"
  ]

/** An https URL with a host and no fragment. It checks the characters, not where in the URL each one is. */
type HttpsText =
  DescribedAs[
    Match["(?i)https://(?![/?:@])(?:[a-z0-9._~:/?@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an https URL with a host and no fragment"
  ]

/** An https URL with a host, and no query or fragment. */
type IssuerText =
  DescribedAs[
    Match["(?i)https://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an https URL with a host and no query or fragment"
  ]

/** An http or https URL with a host. It may have a fragment. */
type WebText =
  DescribedAs[
    Match["(?i)https?://(?![/?#:@])(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an http or https URL with a host"
  ]

/** `b64token` of RFC 6750 section 2.1, what fits in an `Authorization: Bearer` header. */
type Token68 =
  DescribedAs[Match["[A-Za-z0-9._~+/-]+=*"], "Should be letters, digits, '-', '.', '_', '~', '+' or '/', then only '='"]

/** A SHA-256 hash, 32 bytes, as base64url text without padding (RFC 7515 section 2). */
type Sha256Text = DescribedAs[Match["[A-Za-z0-9_-]{43}"], "Should be a SHA-256 hash in base64url: 43 characters"]

/** A signed JWT in compact form (RFC 7515 section 7.1): three base64url parts. The signature is empty with the
  * algorithm `none`, and such a JWT is refused.
  */
type CompactJws =
  DescribedAs[Match["[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"], "Should be a signed JWT in compact form"]

/** A JWT in compact form: signed, in three parts, or encrypted, in five (RFC 7516 section 7.1), whose second part is
  * empty for some algorithms.
  */
type CompactJwt =
  DescribedAs[
    Match["[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+|[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]+){3}"],
    "Should be a signed or encrypted JWT in compact form"
  ]

/** An absolute URI, with or without a fragment. Like [[AbsoluteUri]] otherwise. */
type UriText =
  DescribedAs[
    Match["(?i)(?!https?:(?!//[^/?#@:]))[a-z][a-z0-9+.-]*+:(?:[a-z0-9._~:/?#@!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++"],
    "Should be an absolute URI"
  ]
