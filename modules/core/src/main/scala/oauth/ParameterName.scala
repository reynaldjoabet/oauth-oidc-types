package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** The name of a request or response parameter: a `param-name` (RFC 6749 section 8.2). The constants are all names in
  * the OAuth Parameters registry of IANA, read on 2026-12-23, and after them those that their specification does not
  * register.
  */
type ParameterName = ParameterName.T
object ParameterName
    extends RefinedSubtype[String, DescribedAs[CompiledMatch[
      "[A-Za-z0-9._-]+"
    ], "Should be letters, digits, '-', '.' or '_', and not empty"]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6749
  val ClientId: ParameterName         = ParameterName("client_id")
  val ClientSecret: ParameterName     = ParameterName("client_secret")
  val ResponseType: ParameterName     = ParameterName("response_type")
  val RedirectUri: ParameterName      = ParameterName("redirect_uri")
  val Scope: ParameterName            = ParameterName("scope")
  val State: ParameterName            = ParameterName("state")
  val Code: ParameterName             = ParameterName("code")
  val Error: ParameterName            = ParameterName("error")
  val ErrorDescription: ParameterName = ParameterName("error_description")
  val ErrorUri: ParameterName         = ParameterName("error_uri")
  val GrantType: ParameterName        = ParameterName("grant_type")
  val AccessToken: ParameterName      = ParameterName("access_token")
  val TokenType: ParameterName        = ParameterName("token_type")
  val ExpiresIn: ParameterName        = ParameterName("expires_in")
  val Username: ParameterName         = ParameterName("username")
  val Password: ParameterName         = ParameterName("password")
  val RefreshToken: ParameterName     = ParameterName("refresh_token")
  // OpenID Connect Core 1.0
  val Nonce: ParameterName         = ParameterName("nonce")
  val Display: ParameterName       = ParameterName("display")
  val Prompt: ParameterName        = ParameterName("prompt")
  val MaxAge: ParameterName        = ParameterName("max_age")
  val UiLocales: ParameterName     = ParameterName("ui_locales")
  val ClaimsLocales: ParameterName = ParameterName("claims_locales")
  val IdTokenHint: ParameterName   = ParameterName("id_token_hint")
  val LoginHint: ParameterName     = ParameterName("login_hint")
  val AcrValues: ParameterName     = ParameterName("acr_values")
  val Claims: ParameterName        = ParameterName("claims")
  val Registration: ParameterName  = ParameterName("registration")
  val Request: ParameterName       = ParameterName("request")
  val RequestUri: ParameterName    = ParameterName("request_uri")
  val IdToken: ParameterName       = ParameterName("id_token")
  // OpenID Connect Session Management 1.0
  val SessionState: ParameterName = ParameterName("session_state")
  // RFC 7521
  val Assertion: ParameterName           = ParameterName("assertion")
  val ClientAssertion: ParameterName     = ParameterName("client_assertion")
  val ClientAssertionType: ParameterName = ParameterName("client_assertion_type")
  // RFC 7636
  val CodeVerifier: ParameterName        = ParameterName("code_verifier")
  val CodeChallenge: ParameterName       = ParameterName("code_challenge")
  val CodeChallengeMethod: ParameterName = ParameterName("code_challenge_method")
  // User-Managed Access (UMA) 2.0 Grant
  val ClaimToken: ParameterName = ParameterName("claim_token")
  val Pct: ParameterName        = ParameterName("pct")
  val Rpt: ParameterName        = ParameterName("rpt")
  val Ticket: ParameterName     = ParameterName("ticket")
  val Upgraded: ParameterName   = ParameterName("upgraded")
  // RFC 8485
  val Vtr: ParameterName = ParameterName("vtr")
  // RFC 8628
  val DeviceCode: ParameterName = ParameterName("device_code")
  // RFC 8707
  val Resource: ParameterName = ParameterName("resource")
  // RFC 8693
  val Audience: ParameterName           = ParameterName("audience")
  val RequestedTokenType: ParameterName = ParameterName("requested_token_type")
  val SubjectToken: ParameterName       = ParameterName("subject_token")
  val SubjectTokenType: ParameterName   = ParameterName("subject_token_type")
  val ActorToken: ParameterName         = ParameterName("actor_token")
  val ActorTokenType: ParameterName     = ParameterName("actor_token_type")
  val IssuedTokenType: ParameterName    = ParameterName("issued_token_type")
  // OAuth 2.0 Multiple Response Type Encoding Practices
  val ResponseMode: ParameterName = ParameterName("response_mode")
  // ETSI GS NFV-SEC 022
  val NfvToken: ParameterName = ParameterName("nfv_token")
  // RFC 9207
  val Iss: ParameterName = ParameterName("iss")
  // RFC 9101
  val Sub: ParameterName = ParameterName("sub")
  val Aud: ParameterName = ParameterName("aud")
  val Exp: ParameterName = ParameterName("exp")
  val Nbf: ParameterName = ParameterName("nbf")
  val Iat: ParameterName = ParameterName("iat")
  val Jti: ParameterName = ParameterName("jti")
  // RFC 9200
  val AceProfile: ParameterName = ParameterName("ace_profile")
  // RFC 9203
  val Nonce1: ParameterName               = ParameterName("nonce1")
  val Nonce2: ParameterName               = ParameterName("nonce2")
  val AceClientRecipientId: ParameterName = ParameterName("ace_client_recipientid")
  val AceServerRecipientId: ParameterName = ParameterName("ace_server_recipientid")
  // RFC 9201
  val ReqCnf: ParameterName = ParameterName("req_cnf")
  val RsCnf: ParameterName  = ParameterName("rs_cnf")
  val Cnf: ParameterName    = ParameterName("cnf")
  // RFC 9396
  val AuthorizationDetails: ParameterName = ParameterName("authorization_details")
  // RFC 9449
  val DpopJkt: ParameterName = ParameterName("dpop_jkt")
  // RFC 9594
  val SignInfo: ParameterName     = ParameterName("sign_info")
  val KdcChallenge: ParameterName = ParameterName("kdcchallenge")
  // OpenID Federation 1.0
  val TrustChain: ParameterName = ParameterName("trust_chain")
  // OpenID for Verifiable Presentations 1.0
  val DcqlQuery: ParameterName        = ParameterName("dcql_query")
  val ClientMetadata: ParameterName   = ParameterName("client_metadata")
  val RequestUriMethod: ParameterName = ParameterName("request_uri_method")
  val TransactionData: ParameterName  = ParameterName("transaction_data")
  val WalletNonce: ParameterName      = ParameterName("wallet_nonce")
  val ResponseUri: ParameterName      = ParameterName("response_uri")
  val VpToken: ParameterName          = ParameterName("vp_token")
  val VerifierInfo: ParameterName     = ParameterName("verifier_info")
  val ExpectedOrigins: ParameterName  = ParameterName("expected_origins")
  // Key Management for Group OSCORE using ACE, approved as an RFC
  val EcdhInfo: ParameterName   = ParameterName("ecdh_info")
  val KdcDhCreds: ParameterName = ParameterName("kdc_dh_creds")
  // RFC 7009 (not registered)
  val Token: ParameterName         = ParameterName("token")
  val TokenTypeHint: ParameterName = ParameterName("token_type_hint")
  // OpenID Connect RP-Initiated Logout 1.0 (not registered)
  val PostLogoutRedirectUri: ParameterName = ParameterName("post_logout_redirect_uri")
  val LogoutHint: ParameterName            = ParameterName("logout_hint")
  // OpenID Connect Client-Initiated Backchannel Authentication Flow 1.0 (not registered)
  val ClientNotificationToken: ParameterName = ParameterName("client_notification_token")
  val LoginHintToken: ParameterName          = ParameterName("login_hint_token")
  val BindingMessage: ParameterName          = ParameterName("binding_message")
  val UserCode: ParameterName                = ParameterName("user_code")
  val RequestedExpiry: ParameterName         = ParameterName("requested_expiry")
  val AuthReqId: ParameterName               = ParameterName("auth_req_id")
  // User-Managed Access (UMA) 2.0 Grant (not registered)
  val ClaimTokenFormat: ParameterName  = ParameterName("claim_token_format")
  val ClaimsRedirectUri: ParameterName = ParameterName("claims_redirect_uri")
  // OpenID Connect Core 1.0 section 4 (not registered)
  val TargetLinkUri: ParameterName = ParameterName("target_link_uri")
  // OpenID Connect Front-Channel Logout 1.0 and Back-Channel Logout 1.0 (not registered)
  val Sid: ParameterName         = ParameterName("sid")
  val LogoutToken: ParameterName = ParameterName("logout_token")
  // OpenID Federation 1.0 (not registered)
  val TrustAnchor: ParameterName   = ParameterName("trust_anchor")
  val EntityType: ParameterName    = ParameterName("entity_type")
  val TrustMarked: ParameterName   = ParameterName("trust_marked")
  val TrustMarkType: ParameterName = ParameterName("trust_mark_type")
  val TrustMark: ParameterName     = ParameterName("trust_mark")
  val Intermediate: ParameterName  = ParameterName("intermediate")
  // JWT Secured Authorization Response Mode (JARM) (not registered)
  val Response: ParameterName = ParameterName("response")
  // OpenID for Verifiable Credential Issuance 1.0 (not registered)
  val IssuerState: ParameterName       = ParameterName("issuer_state")
  val PreAuthorizedCode: ParameterName = ParameterName("pre-authorized_code")
  val TxCode: ParameterName            = ParameterName("tx_code")
  // The same, in the URL of a credential offer (not registered)
  val CredentialOffer: ParameterName    = ParameterName("credential_offer")
  val CredentialOfferUri: ParameterName = ParameterName("credential_offer_uri")
  // OpenID for Verifiable Presentations 1.0, sent to the request_uri (not registered)
  val WalletMetadata: ParameterName = ParameterName("wallet_metadata")
  // OpenID Connect Native SSO for Mobile Apps 1.0, a draft (not registered)
  val DeviceSecret: ParameterName = ParameterName("device_secret")
  // Grant Management for OAuth 2.0, a draft (not registered)
  val GrantId: ParameterName               = ParameterName("grant_id")
  val GrantManagementAction: ParameterName = ParameterName("grant_management_action")
}
