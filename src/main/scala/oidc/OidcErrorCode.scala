package oidc

import oauth.ErrorCode

/** The error codes that OpenID Connect Core 1.0 adds to those of OAuth (section 3.1.2.6). They are ordinary
  * [[oauth.ErrorCode]]s.
  */
object OidcErrorCode {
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
}
