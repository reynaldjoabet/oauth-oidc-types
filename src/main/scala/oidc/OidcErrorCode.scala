package oidc

import oauth.*

/** The error codes that the specifications of the OpenID Foundation add to those of OAuth. They are ordinary
  * [[oauth.ErrorCode]]s.
  */
object OidcErrorCode {
  // OpenID Connect Core section 3.1.2.6

  /** The server has to show the user a page, and the request had [[Prompt.NoInteraction]]. */
  val InteractionRequired: ErrorCode = ErrorCode("interaction_required")

  /** The user has to sign in, and the request had [[Prompt.NoInteraction]]. */
  val LoginRequired: ErrorCode = ErrorCode("login_required")

  /** The user has to choose an account, and the request had [[Prompt.NoInteraction]]. */
  val AccountSelectionRequired: ErrorCode = ErrorCode("account_selection_required")

  /** The user has to consent, and the request had [[Prompt.NoInteraction]]. */
  val ConsentRequired: ErrorCode = ErrorCode("consent_required")

  /** The `request_uri` cannot be fetched, or what it returns is not valid. */
  val InvalidRequestUri: ErrorCode = ErrorCode("invalid_request_uri")

  /** The request object is not valid. */
  val InvalidRequestObject: ErrorCode = ErrorCode("invalid_request_object")

  /** The server does not support the `request` parameter. */
  val RequestNotSupported: ErrorCode = ErrorCode("request_not_supported")

  /** The server does not support the `request_uri` parameter. */
  val RequestUriNotSupported: ErrorCode = ErrorCode("request_uri_not_supported")

  /** The server does not support the `registration` parameter. */
  val RegistrationNotSupported: ErrorCode = ErrorCode("registration_not_supported")

  // OpenID Connect Core Error Code unmet_authentication_requirements

  /** The user could not be authenticated in the way the client requires, for example with the `acr` it asked for. */
  val UnmetAuthenticationRequirements: ErrorCode = ErrorCode("unmet_authentication_requirements")

  // Client-Initiated Backchannel Authentication Flow sections 12 and 13

  /** The `login_hint_token` has expired. */
  val ExpiredLoginHintToken: ErrorCode = ErrorCode("expired_login_hint_token")

  /** The hint in the request does not lead to a user. */
  val UnknownUserId: ErrorCode = ErrorCode("unknown_user_id")

  /** The request needs the user code of the user. */
  val MissingUserCode: ErrorCode = ErrorCode("missing_user_code")

  /** The user code is wrong. */
  val InvalidUserCode: ErrorCode = ErrorCode("invalid_user_code")

  /** The binding message is not valid or not acceptable here. */
  val InvalidBindingMessage: ErrorCode = ErrorCode("invalid_binding_message")

  /** Something unexpected went wrong. Only for clients that get their tokens with [[oidc.ciba.TokenDeliveryMode.Push]].
    */
  val TransactionFailed: ErrorCode = ErrorCode("transaction_failed")

  // OpenID Federation section 8.9

  /** The endpoint does not answer for this issuer. Status 404. */
  val InvalidIssuer: ErrorCode = ErrorCode("invalid_issuer")

  /** The endpoint does not answer for this subject. Status 404. */
  val InvalidSubject: ErrorCode = ErrorCode("invalid_subject")

  /** The trust anchor cannot be found or used. Status 404. */
  val InvalidTrustAnchor: ErrorCode = ErrorCode("invalid_trust_anchor")

  /** The trust chain cannot be validated. Status 400. */
  val InvalidTrustChain: ErrorCode = ErrorCode("invalid_trust_chain")

  /** The metadata or a metadata policy is not valid, or they conflict. Status 400. */
  val InvalidMetadata: ErrorCode = ErrorCode("invalid_metadata")

  /** The entity cannot be found. Status 404. */
  val NotFound: ErrorCode = ErrorCode("not_found")

  /** The server does not support a parameter of the request. Status 400. */
  val UnsupportedParameter: ErrorCode = ErrorCode("unsupported_parameter")

  // OpenID for Verifiable Presentations section 8.5

  /** The wallet supports none of the credential formats that were asked for. */
  val VpFormatsNotSupported: ErrorCode = ErrorCode("vp_formats_not_supported")

  /** The `request_uri_method` is neither `get` nor `post`. */
  val InvalidRequestUriMethod: ErrorCode = ErrorCode("invalid_request_uri_method")

  /** An entry of `transaction_data` has an unknown type, wrong or missing fields, or needs a credential that the wallet
    * does not have.
    */
  val InvalidTransactionData: ErrorCode = ErrorCode("invalid_transaction_data")

  /** The wallet seems to be unavailable. What received the request in its place answers for it. */
  val WalletUnavailable: ErrorCode = ErrorCode("wallet_unavailable")

  // OpenID for Verifiable Credential Issuance sections 8.3.1.2 and 9.3

  /** The credential request is malformed: a parameter is missing, wrong or sent twice. */
  val InvalidCredentialRequest: ErrorCode = ErrorCode("invalid_credential_request")

  /** The issuer does not have this credential configuration. */
  val UnknownCredentialConfiguration: ErrorCode = ErrorCode("unknown_credential_configuration")

  /** The issuer does not have this credential identifier. */
  val UnknownCredentialIdentifier: ErrorCode = ErrorCode("unknown_credential_identifier")

  /** A key proof is missing or not valid. */
  val InvalidProof: ErrorCode = ErrorCode("invalid_proof")

  /** A key proof has a wrong `c_nonce`. The wallet gets a new one and tries again. */
  val InvalidNonce: ErrorCode = ErrorCode("invalid_nonce")

  /** The encryption parameters are not valid, or are missing where the issuer requires encryption. */
  val InvalidEncryptionParameters: ErrorCode = ErrorCode("invalid_encryption_parameters")

  /** The issuer refuses the request. Trying again does not help. */
  val CredentialRequestDenied: ErrorCode = ErrorCode("credential_request_denied")

  /** The `transaction_id` is not from this issuer, or was already used to get the credential. */
  val InvalidTransactionId: ErrorCode = ErrorCode("invalid_transaction_id")

  // OpenID for Verifiable Credential Issuance section 11.3

  /** The `notification_id` of a notification request is not valid. */
  val InvalidNotificationId: ErrorCode = ErrorCode("invalid_notification_id")

  /** A notification request is malformed: a parameter is missing, wrong or sent twice. */
  val InvalidNotificationRequest: ErrorCode = ErrorCode("invalid_notification_request")
}
