package oidc

import oauth.ErrorCode

/** The error codes that the specifications of the OpenID Foundation add to those of OAuth. They are ordinary
  * [[oauth.ErrorCode]]s.
  */
object OidcErrorCode {
  // OpenID Connect Core section 3.1.2.6
  val InteractionRequired: ErrorCode      = ErrorCode("interaction_required")
  val LoginRequired: ErrorCode            = ErrorCode("login_required")
  val AccountSelectionRequired: ErrorCode = ErrorCode("account_selection_required")
  val ConsentRequired: ErrorCode          = ErrorCode("consent_required")
  val InvalidRequestUri: ErrorCode        = ErrorCode("invalid_request_uri")
  val InvalidRequestObject: ErrorCode     = ErrorCode("invalid_request_object")
  val RequestNotSupported: ErrorCode      = ErrorCode("request_not_supported")
  val RequestUriNotSupported: ErrorCode   = ErrorCode("request_uri_not_supported")
  val RegistrationNotSupported: ErrorCode = ErrorCode("registration_not_supported")

  // OpenID Connect Core Error Code unmet_authentication_requirements
  val UnmetAuthenticationRequirements: ErrorCode = ErrorCode("unmet_authentication_requirements")
  // Client-Initiated Backchannel Authentication Flow sections 12 and 13
  val ExpiredLoginHintToken: ErrorCode = ErrorCode("expired_login_hint_token")
  val UnknownUserId: ErrorCode         = ErrorCode("unknown_user_id")
  val MissingUserCode: ErrorCode       = ErrorCode("missing_user_code")
  val InvalidUserCode: ErrorCode       = ErrorCode("invalid_user_code")
  val InvalidBindingMessage: ErrorCode = ErrorCode("invalid_binding_message")
  val TransactionFailed: ErrorCode     = ErrorCode("transaction_failed")
  // OpenID Federation section 8.9
  val InvalidIssuer: ErrorCode        = ErrorCode("invalid_issuer")
  val InvalidSubject: ErrorCode       = ErrorCode("invalid_subject")
  val InvalidTrustAnchor: ErrorCode   = ErrorCode("invalid_trust_anchor")
  val InvalidTrustChain: ErrorCode    = ErrorCode("invalid_trust_chain")
  val InvalidMetadata: ErrorCode      = ErrorCode("invalid_metadata")
  val NotFound: ErrorCode             = ErrorCode("not_found")
  val UnsupportedParameter: ErrorCode = ErrorCode("unsupported_parameter")
  // OpenID for Verifiable Presentations section 8.5
  val VpFormatsNotSupported: ErrorCode   = ErrorCode("vp_formats_not_supported")
  val InvalidRequestUriMethod: ErrorCode = ErrorCode("invalid_request_uri_method")
  val WalletUnavailable: ErrorCode       = ErrorCode("wallet_unavailable")
  // OpenID for Verifiable Credential Issuance sections 8.3.1.2 and 9.3
  val InvalidCredentialRequest: ErrorCode       = ErrorCode("invalid_credential_request")
  val UnknownCredentialConfiguration: ErrorCode = ErrorCode("unknown_credential_configuration")
  val UnknownCredentialIdentifier: ErrorCode    = ErrorCode("unknown_credential_identifier")
  val InvalidProof: ErrorCode                   = ErrorCode("invalid_proof")
  val InvalidNonce: ErrorCode                   = ErrorCode("invalid_nonce")
  val InvalidEncryptionParameters: ErrorCode    = ErrorCode("invalid_encryption_parameters")
  val CredentialRequestDenied: ErrorCode        = ErrorCode("credential_request_denied")
  val InvalidTransactionId: ErrorCode           = ErrorCode("invalid_transaction_id")
}
