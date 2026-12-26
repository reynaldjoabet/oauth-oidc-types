package testkit

/** One example of every member that IANA lists for each document (OAuth Parameters registry, read on 2026-12-23),
  * without those of ETSI, and of those that UMA and Verifiable Credential Issuance define and IANA does not list.
  */
object RegisteredMembers {
  val AuthorizationServer: String =
    """|{
      |  "issuer": "https://as.example",
      |  "authorization_endpoint": "https://x.example/authorization_endpoint",
      |  "token_endpoint": "https://x.example/token_endpoint",
      |  "jwks_uri": "https://x.example/jwks_uri",
      |  "registration_endpoint": "https://x.example/registration_endpoint",
      |  "scopes_supported": [
      |    "openid",
      |    "a:b"
      |  ],
      |  "response_types_supported": [
      |    "code",
      |    "code id_token"
      |  ],
      |  "response_modes_supported": [
      |    "query"
      |  ],
      |  "grant_types_supported": [
      |    "authorization_code"
      |  ],
      |  "token_endpoint_auth_methods_supported": [
      |    "private_key_jwt"
      |  ],
      |  "token_endpoint_auth_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "service_documentation": "https://x.example/service_documentation",
      |  "ui_locales_supported": [
      |    "en",
      |    "fr-CA"
      |  ],
      |  "op_policy_uri": "https://x.example/op_policy_uri",
      |  "op_tos_uri": "https://x.example/op_tos_uri",
      |  "revocation_endpoint": "https://x.example/revocation_endpoint",
      |  "revocation_endpoint_auth_methods_supported": [
      |    "private_key_jwt"
      |  ],
      |  "revocation_endpoint_auth_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "introspection_endpoint": "https://x.example/introspection_endpoint",
      |  "introspection_endpoint_auth_methods_supported": [
      |    "private_key_jwt"
      |  ],
      |  "introspection_endpoint_auth_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "code_challenge_methods_supported": [
      |    "S256"
      |  ],
      |  "signed_metadata": "a.b.c",
      |  "device_authorization_endpoint": "https://x.example/device_authorization_endpoint",
      |  "tls_client_certificate_bound_access_tokens": true,
      |  "mtls_endpoint_aliases": {
      |    "token_endpoint": "https://mtls.as.example/token"
      |  },
      |  "require_signed_request_object": true,
      |  "pushed_authorization_request_endpoint": "https://x.example/pushed_authorization_request_endpoint",
      |  "require_pushed_authorization_requests": true,
      |  "introspection_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "introspection_encryption_alg_values_supported": [
      |    "RSA-OAEP"
      |  ],
      |  "introspection_encryption_enc_values_supported": [
      |    "A256GCM"
      |  ],
      |  "authorization_response_iss_parameter_supported": true,
      |  "authorization_details_types_supported": [
      |    "payment"
      |  ],
      |  "dpop_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "protected_resources": [
      |    "https://api.example"
      |  ],
      |  "identity_chaining_requested_token_types_supported": [
      |    "urn:ietf:params:oauth:token-type:jwt"
      |  ],
      |  "status_list_aggregation_endpoint": "https://x.example/statuslists",
      |  "client_registration_types_supported": ["automatic", "explicit"],
      |  "federation_registration_endpoint": "https://x.example/federation",
      |  "signed_jwks_uri": "https://x.example/signed_jwks_uri",
      |  "jwks": {"keys": []},
      |  "contacts": ["ops@example.com"],
      |  "logo_uri": "https://x.example/logo.png",
      |  "organization_name": "Example",
      |  "display_name": "Server",
      |  "description": "An example",
      |  "keywords": ["a", "b"],
      |  "information_uri": "https://x.example/information",
      |  "organization_uri": "https://x.example/organization",
      |  "claims_interaction_endpoint": "https://x.example/claims",
      |  "uma_profiles_supported": ["https://x.example/profile"],
      |  "permission_endpoint": "https://x.example/permission",
      |  "resource_registration_endpoint": "https://x.example/resources",
      |  "pre-authorized_grant_anonymous_access_supported": true
      |}""".stripMargin

  /** With two members that their specifications define and IANA does not list. */
  val OpenIdProvider: String =
    """|{
      |  "issuer": "https://as.example",
      |  "authorization_endpoint": "https://x.example/authorization_endpoint",
      |  "token_endpoint": "https://x.example/token_endpoint",
      |  "jwks_uri": "https://x.example/jwks_uri",
      |  "registration_endpoint": "https://x.example/registration_endpoint",
      |  "scopes_supported": [
      |    "openid",
      |    "a:b"
      |  ],
      |  "response_types_supported": [
      |    "code",
      |    "code id_token"
      |  ],
      |  "response_modes_supported": [
      |    "query"
      |  ],
      |  "grant_types_supported": [
      |    "authorization_code"
      |  ],
      |  "token_endpoint_auth_methods_supported": [
      |    "private_key_jwt"
      |  ],
      |  "token_endpoint_auth_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "service_documentation": "https://x.example/service_documentation",
      |  "ui_locales_supported": [
      |    "en",
      |    "fr-CA"
      |  ],
      |  "op_policy_uri": "https://x.example/op_policy_uri",
      |  "op_tos_uri": "https://x.example/op_tos_uri",
      |  "revocation_endpoint": "https://x.example/revocation_endpoint",
      |  "revocation_endpoint_auth_methods_supported": [
      |    "private_key_jwt"
      |  ],
      |  "revocation_endpoint_auth_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "introspection_endpoint": "https://x.example/introspection_endpoint",
      |  "introspection_endpoint_auth_methods_supported": [
      |    "private_key_jwt"
      |  ],
      |  "introspection_endpoint_auth_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "code_challenge_methods_supported": [
      |    "S256"
      |  ],
      |  "signed_metadata": "a.b.c",
      |  "device_authorization_endpoint": "https://x.example/device_authorization_endpoint",
      |  "tls_client_certificate_bound_access_tokens": true,
      |  "mtls_endpoint_aliases": {
      |    "token_endpoint": "https://mtls.as.example/token"
      |  },
      |  "userinfo_endpoint": "https://x.example/userinfo_endpoint",
      |  "acr_values_supported": [
      |    "0"
      |  ],
      |  "subject_types_supported": [
      |    "pairwise"
      |  ],
      |  "id_token_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "id_token_encryption_alg_values_supported": [
      |    "RSA-OAEP"
      |  ],
      |  "id_token_encryption_enc_values_supported": [
      |    "A256GCM"
      |  ],
      |  "userinfo_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "userinfo_encryption_alg_values_supported": [
      |    "RSA-OAEP"
      |  ],
      |  "userinfo_encryption_enc_values_supported": [
      |    "A256GCM"
      |  ],
      |  "request_object_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "request_object_encryption_alg_values_supported": [
      |    "RSA-OAEP"
      |  ],
      |  "request_object_encryption_enc_values_supported": [
      |    "A256GCM"
      |  ],
      |  "display_values_supported": [
      |    "page"
      |  ],
      |  "claim_types_supported": [
      |    "normal"
      |  ],
      |  "claims_supported": [
      |    "sub"
      |  ],
      |  "claims_locales_supported": [
      |    "de"
      |  ],
      |  "claims_parameter_supported": true,
      |  "request_parameter_supported": true,
      |  "request_uri_parameter_supported": true,
      |  "require_request_uri_registration": true,
      |  "require_signed_request_object": true,
      |  "pushed_authorization_request_endpoint": "https://x.example/pushed_authorization_request_endpoint",
      |  "require_pushed_authorization_requests": true,
      |  "introspection_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "introspection_encryption_alg_values_supported": [
      |    "RSA-OAEP"
      |  ],
      |  "introspection_encryption_enc_values_supported": [
      |    "A256GCM"
      |  ],
      |  "authorization_response_iss_parameter_supported": true,
      |  "check_session_iframe": "https://x.example/check_session_iframe",
      |  "frontchannel_logout_supported": true,
      |  "backchannel_logout_supported": true,
      |  "backchannel_logout_session_supported": true,
      |  "end_session_endpoint": "https://x.example/end_session_endpoint",
      |  "backchannel_token_delivery_modes_supported": [
      |    "poll"
      |  ],
      |  "backchannel_authentication_endpoint": "https://x.example/backchannel_authentication_endpoint",
      |  "backchannel_authentication_request_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "backchannel_user_code_parameter_supported": true,
      |  "authorization_details_types_supported": [
      |    "payment"
      |  ],
      |  "dpop_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "protected_resources": [
      |    "https://api.example"
      |  ],
      |  "identity_chaining_requested_token_types_supported": [
      |    "urn:ietf:params:oauth:token-type:jwt"
      |  ],
      |  "frontchannel_logout_session_supported": true,
      |  "prompt_values_supported": [
      |    "create"
      |  ]
      |}""".stripMargin

  val Client: String =
    """|{
      |  "redirect_uris": [
      |    "https://client.example/cb"
      |  ],
      |  "token_endpoint_auth_method": "none",
      |  "grant_types": [
      |    "refresh_token"
      |  ],
      |  "response_types": [
      |    "code"
      |  ],
      |  "client_name": "My Client",
      |  "client_uri": "https://x.example/client_uri",
      |  "logo_uri": "https://x.example/logo_uri",
      |  "scope": "a b",
      |  "contacts": [
      |    "a@b.example"
      |  ],
      |  "tos_uri": "https://x.example/tos_uri",
      |  "policy_uri": "https://x.example/policy_uri",
      |  "jwks_uri": "https://x.example/jwks_uri",
      |  "jwks": {
      |    "keys": []
      |  },
      |  "software_id": "x",
      |  "software_version": "1.0",
      |  "software_statement": "a.b.c",
      |  "tls_client_certificate_bound_access_tokens": true,
      |  "tls_client_auth_subject_dn": "client.example",
      |  "tls_client_auth_san_dns": "client.example",
      |  "tls_client_auth_san_uri": "client.example",
      |  "tls_client_auth_san_ip": "client.example",
      |  "tls_client_auth_san_email": "client.example",
      |  "require_signed_request_object": true,
      |  "require_pushed_authorization_requests": true,
      |  "introspection_signed_response_alg": "ES256",
      |  "introspection_encrypted_response_alg": "RSA-OAEP",
      |  "introspection_encrypted_response_enc": "A256GCM",
      |  "authorization_details_types": [
      |    "payment"
      |  ],
      |  "dpop_bound_access_tokens": true,
      |  "use_mtls_endpoint_aliases": true,
      |  "authorization_signed_response_alg": "ES256",
      |  "authorization_encrypted_response_alg": "RSA-OAEP",
      |  "authorization_encrypted_response_enc": "A256GCM",
      |  "client_registration_types": ["automatic"],
      |  "signed_jwks_uri": "https://x.example/signed_jwks_uri",
      |  "organization_name": "Example",
      |  "description": "An example",
      |  "keywords": ["a", "b"],
      |  "information_uri": "https://x.example/information",
      |  "organization_uri": "https://x.example/organization",
      |  "claims_redirect_uris": ["https://x.example/claims"],
      |  "encrypted_response_enc_values_supported": ["A256GCM"],
      |  "vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"]}},
      |  "credential_offer_endpoint": "openid-credential-offer://"
      |}""".stripMargin

  /** With four members of CIBA that IANA does not list. */
  val OpenIdClient: String =
    """|{
      |  "redirect_uris": [
      |    "https://client.example/cb"
      |  ],
      |  "token_endpoint_auth_method": "none",
      |  "grant_types": [
      |    "refresh_token"
      |  ],
      |  "response_types": [
      |    "code"
      |  ],
      |  "client_name": "My Client",
      |  "client_uri": "https://x.example/client_uri",
      |  "logo_uri": "https://x.example/logo_uri",
      |  "scope": "a b",
      |  "contacts": [
      |    "a@b.example"
      |  ],
      |  "tos_uri": "https://x.example/tos_uri",
      |  "policy_uri": "https://x.example/policy_uri",
      |  "jwks_uri": "https://x.example/jwks_uri",
      |  "jwks": {
      |    "keys": []
      |  },
      |  "software_id": "x",
      |  "software_version": "1.0",
      |  "software_statement": "a.b.c",
      |  "application_type": "web",
      |  "sector_identifier_uri": "https://x.example/sector_identifier_uri",
      |  "subject_type": "public",
      |  "id_token_signed_response_alg": "ES256",
      |  "id_token_encrypted_response_alg": "RSA-OAEP",
      |  "id_token_encrypted_response_enc": "A256GCM",
      |  "userinfo_signed_response_alg": "ES256",
      |  "userinfo_encrypted_response_alg": "RSA-OAEP",
      |  "userinfo_encrypted_response_enc": "A256GCM",
      |  "request_object_signing_alg": "ES256",
      |  "request_object_encryption_alg": "RSA-OAEP",
      |  "request_object_encryption_enc": "A256GCM",
      |  "token_endpoint_auth_signing_alg": "ES256",
      |  "default_max_age": 60,
      |  "require_auth_time": true,
      |  "default_acr_values": [
      |    "0"
      |  ],
      |  "initiate_login_uri": "https://x.example/initiate_login_uri",
      |  "request_uris": [
      |    "https://client.example/r#h"
      |  ],
      |  "tls_client_certificate_bound_access_tokens": true,
      |  "tls_client_auth_subject_dn": "client.example",
      |  "tls_client_auth_san_dns": "client.example",
      |  "tls_client_auth_san_uri": "client.example",
      |  "tls_client_auth_san_ip": "client.example",
      |  "tls_client_auth_san_email": "client.example",
      |  "require_signed_request_object": true,
      |  "require_pushed_authorization_requests": true,
      |  "introspection_signed_response_alg": "ES256",
      |  "introspection_encrypted_response_alg": "RSA-OAEP",
      |  "introspection_encrypted_response_enc": "A256GCM",
      |  "frontchannel_logout_uri": "https://x.example/frontchannel_logout_uri",
      |  "frontchannel_logout_session_required": true,
      |  "backchannel_logout_uri": "https://x.example/backchannel_logout_uri",
      |  "backchannel_logout_session_required": true,
      |  "post_logout_redirect_uris": [
      |    "com.example:/out"
      |  ],
      |  "authorization_details_types": [
      |    "payment"
      |  ],
      |  "dpop_bound_access_tokens": true,
      |  "use_mtls_endpoint_aliases": true,
      |  "authorization_signed_response_alg": "ES256",
      |  "authorization_encrypted_response_alg": "RSA-OAEP",
      |  "authorization_encrypted_response_enc": "A256GCM",
      |  "backchannel_token_delivery_mode": "ping",
      |  "backchannel_client_notification_endpoint": "https://x.example/backchannel_client_notification_endpoint",
      |  "backchannel_authentication_request_signing_alg": "ES256",
      |  "backchannel_user_code_parameter": true,
      |  "client_registration_types": ["automatic"],
      |  "signed_jwks_uri": "https://x.example/signed_jwks_uri",
      |  "organization_name": "Example",
      |  "description": "An example",
      |  "keywords": ["a", "b"],
      |  "information_uri": "https://x.example/information",
      |  "organization_uri": "https://x.example/organization",
      |  "claims_redirect_uris": ["https://x.example/claims"],
      |  "encrypted_response_enc_values_supported": ["A256GCM"],
      |  "vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"]}},
      |  "credential_offer_endpoint": "openid-credential-offer://",
      |  "subject_types_supported": ["pairwise"],
      |  "id_token_signing_alg_values_supported": ["ES256"],
      |  "id_token_encryption_alg_values_supported": ["RSA-OAEP"],
      |  "id_token_encryption_enc_values_supported": ["A256GCM"],
      |  "userinfo_signing_alg_values_supported": ["ES256"],
      |  "userinfo_encryption_alg_values_supported": ["RSA-OAEP"],
      |  "userinfo_encryption_enc_values_supported": ["A256GCM"],
      |  "request_object_signing_alg_values_supported": ["ES256"],
      |  "request_object_encryption_alg_values_supported": ["RSA-OAEP"],
      |  "request_object_encryption_enc_values_supported": ["A256GCM"],
      |  "authorization_signing_alg_values_supported": ["ES256"],
      |  "authorization_encryption_alg_values_supported": ["RSA-OAEP"],
      |  "authorization_encryption_enc_values_supported": ["A256GCM"],
      |  "introspection_signing_alg_values_supported": ["ES256"],
      |  "introspection_encryption_alg_values_supported": ["RSA-OAEP"],
      |  "introspection_encryption_enc_values_supported": ["A256GCM"],
      |  "token_endpoint_auth_methods_supported": ["private_key_jwt"],
      |  "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
      |  "backchannel_authentication_request_signing_alg_values_supported": ["ES256"]
      |}""".stripMargin

  val ClientRegistration: String =
    """|{
      |  "redirect_uris": [
      |    "https://client.example/cb"
      |  ],
      |  "token_endpoint_auth_method": "none",
      |  "grant_types": [
      |    "refresh_token"
      |  ],
      |  "response_types": [
      |    "code"
      |  ],
      |  "client_name": "My Client",
      |  "client_uri": "https://x.example/client_uri",
      |  "logo_uri": "https://x.example/logo_uri",
      |  "scope": "a b",
      |  "contacts": [
      |    "a@b.example"
      |  ],
      |  "tos_uri": "https://x.example/tos_uri",
      |  "policy_uri": "https://x.example/policy_uri",
      |  "jwks_uri": "https://x.example/jwks_uri",
      |  "jwks": {
      |    "keys": []
      |  },
      |  "software_id": "x",
      |  "software_version": "1.0",
      |  "client_id": "c1",
      |  "client_secret": "s3cr3t",
      |  "client_id_issued_at": 1700000000,
      |  "client_secret_expires_at": 0,
      |  "software_statement": "a.b.c",
      |  "registration_access_token": "s3cr3t",
      |  "registration_client_uri": "https://x.example/registration_client_uri",
      |  "tls_client_certificate_bound_access_tokens": true,
      |  "tls_client_auth_subject_dn": "client.example",
      |  "tls_client_auth_san_dns": "client.example",
      |  "tls_client_auth_san_uri": "client.example",
      |  "tls_client_auth_san_ip": "client.example",
      |  "tls_client_auth_san_email": "client.example",
      |  "require_signed_request_object": true,
      |  "require_pushed_authorization_requests": true,
      |  "introspection_signed_response_alg": "ES256",
      |  "introspection_encrypted_response_alg": "RSA-OAEP",
      |  "introspection_encrypted_response_enc": "A256GCM",
      |  "authorization_details_types": [
      |    "payment"
      |  ],
      |  "dpop_bound_access_tokens": true,
      |  "use_mtls_endpoint_aliases": true,
      |  "authorization_signed_response_alg": "ES256",
      |  "authorization_encrypted_response_alg": "RSA-OAEP",
      |  "authorization_encrypted_response_enc": "A256GCM"
      |}""".stripMargin

  val ProtectedResource: String =
    """|{
      |  "resource": "https://api.example/v1",
      |  "authorization_servers": [
      |    "https://as.example"
      |  ],
      |  "jwks_uri": "https://x.example/jwks_uri",
      |  "scopes_supported": [
      |    "openid",
      |    "a:b"
      |  ],
      |  "bearer_methods_supported": [],
      |  "resource_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "resource_name": "API",
      |  "resource_documentation": "https://x.example/resource_documentation",
      |  "resource_policy_uri": "https://x.example/resource_policy_uri",
      |  "resource_tos_uri": "https://x.example/resource_tos_uri",
      |  "tls_client_certificate_bound_access_tokens": true,
      |  "authorization_details_types_supported": [
      |    "payment"
      |  ],
      |  "dpop_signing_alg_values_supported": [
      |    "ES256"
      |  ],
      |  "dpop_bound_access_tokens_required": true,
      |  "signed_metadata": "a.b.c",
      |  "signed_jwks_uri": "https://x.example/signed_jwks_uri",
      |  "jwks": {"keys": []},
      |  "contacts": ["ops@example.com"],
      |  "logo_uri": "https://x.example/logo.png",
      |  "organization_name": "Example",
      |  "description": "An example",
      |  "keywords": ["a", "b"],
      |  "organization_uri": "https://x.example/organization"
      |}""".stripMargin
}
