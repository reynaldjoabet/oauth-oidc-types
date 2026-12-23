package testkit

/** The values that IANA lists, read on 2026-12-23. The claims are those of OAuth, OpenID Connect and the specifications
  * they use; algorithms that are only for keys are left out.
  */
object RegisteredValues {
  private def words(text: String): Set[String] = text.split("\\s+").filter(_.nonEmpty).toSet

  val ErrorCodes: Set[String] = words("""
    invalid_request unauthorized_client access_denied unsupported_response_type invalid_scope
    server_error temporarily_unavailable invalid_client invalid_grant unsupported_grant_type
    invalid_token insufficient_scope unsupported_token_type interaction_required login_required
    account_selection_required consent_required invalid_request_uri invalid_request_object
    request_not_supported request_uri_not_supported registration_not_supported need_info
    request_denied request_submitted invalid_redirect_uri invalid_client_metadata
    invalid_software_statement unapproved_software_statement authorization_pending slow_down
    expired_token invalid_target unsupported_pop_key incompatible_ace_profiles
    invalid_authorization_details invalid_dpop_proof use_dpop_nonce insufficient_user_authentication
    invalid_issuer invalid_subject invalid_trust_anchor invalid_trust_chain invalid_metadata
    not_found unsupported_parameter vp_formats_not_supported invalid_request_uri_method
    wallet_unavailable
  """)

  val ParameterNames: Set[String] = words("""
    client_id client_secret response_type redirect_uri scope state code error error_description
    error_uri grant_type access_token token_type expires_in username password refresh_token nonce
    display prompt max_age ui_locales claims_locales id_token_hint login_hint acr_values claims
    registration request request_uri id_token session_state assertion client_assertion
    client_assertion_type code_verifier code_challenge code_challenge_method claim_token pct rpt
    ticket upgraded vtr device_code resource audience requested_token_type subject_token
    subject_token_type actor_token actor_token_type issued_token_type response_mode nfv_token iss
    sub aud exp nbf iat jti ace_profile nonce1 nonce2 ace_client_recipientid ace_server_recipientid
    req_cnf rs_cnf cnf authorization_details dpop_jkt sign_info kdcchallenge trust_chain dcql_query
    client_metadata request_uri_method transaction_data wallet_nonce response_uri vp_token
    verifier_info expected_origins ecdh_info kdc_dh_creds
  """)

  val TokenTypes: Set[String] = words("""
    Bearer N_A PoP DPoP
  """)

  val TokenTypeHints: Set[String] = words("""
    access_token refresh_token pct
  """)

  val ClientAuthenticationMethods: Set[String] = words("""
	none client_secret_post client_secret_basic client_secret_jwt private_key_jwt tls_client_auth
    self_signed_tls_client_auth
  """)

  val CodeChallengeMethods: Set[String] = words("""
    plain S256
  """)

  val AuthenticationMethods: Set[String] = words("""
    face fpt geo hwk iris kba mca mfa otp pin pop pwd rba retina sc sms swk tel user vbm wia
  """)

  val SigningAlgorithms: Set[String] = words("""
    HS256 HS384 HS512 RS256 RS384 RS512 ES256 ES384 ES512 PS256 PS384 PS512 none EdDSA ES256K
    ML-DSA-44 ML-DSA-65 ML-DSA-87 Ed25519 Ed448
  """)

  val KeyEncryptionAlgorithms: Set[String] = words("""
    RSA1_5 RSA-OAEP RSA-OAEP-256 A128KW A192KW A256KW dir ECDH-ES ECDH-ES+A128KW ECDH-ES+A192KW
    ECDH-ES+A256KW A128GCMKW A192GCMKW A256GCMKW PBES2-HS256+A128KW PBES2-HS384+A192KW
    PBES2-HS512+A256KW RSA-OAEP-384 RSA-OAEP-512 HPKE-0 HPKE-1 HPKE-2 HPKE-3 HPKE-4 HPKE-5 HPKE-6
    HPKE-7 HPKE-0-KE HPKE-1-KE HPKE-2-KE HPKE-3-KE HPKE-5-KE HPKE-7-KE
  """)

  val ContentEncryptionAlgorithms: Set[String] = words("""
    A128CBC-HS256 A192CBC-HS384 A256CBC-HS512 A128GCM A192GCM A256GCM
  """)

  val CompressionAlgorithms: Set[String] = words("""
    DEF
  """)

  val HeaderNames: Set[String] = words("""
    alg jku jwk kid x5u x5c x5t x5t#S256 typ cty crit enc zip epk apu apv iv tag p2s p2c iss sub aud
    b64 ppt url nonce svt iheSSId jwt client_id trust_chain peer_trust_chain ek psk_id
  """)

  val KeyMembers: Set[String] = words("""
    kty use key_ops alg kid x5u x5c x5t x5t#S256 crv x y d n e p q dp dq qi oth k ext iat nbf exp
    revoked pub priv
  """)

  val KeyTypes: Set[String] = words("""
    EC RSA oct OKP AKP
  """)

  val KeyCurves: Set[String] = words("""
    P-256 P-384 P-521 Ed25519 Ed448 X25519 X448 secp256k1
  """)

  val KeyUses: Set[String] = words("""
    sig enc
  """)

  val KeyOperations: Set[String] = words("""
    sign verify encrypt decrypt wrapKey unwrapKey deriveKey deriveBits
  """)

  val ClaimNames: Set[String] = words("""
    iss sub aud exp nbf iat jti name given_name family_name middle_name nickname preferred_username
    profile picture website email email_verified gender birthdate zoneinfo locale phone_number
    phone_number_verified address updated_at azp nonce auth_time at_hash c_hash acr amr sub_jwk cnf
    events toe txn sid vot vtm act scope client_id may_act ace_profile cnonce exi roles groups
    entitlements token_introspection authorization_details verified_claims place_of_birth
    nationalities birth_family_name birth_given_name birth_middle_name salutation title msisdn
    also_known_as htm htu ath sub_id _claim_names _claim_sources
    _sd ... _sd_alg sd_hash jwks metadata constraints crit ref delegation logo_uri
    authority_hints trust_anchor_hints trust_marks trust_mark_issuers trust_mark_owners
    metadata_policy metadata_policy_crit source_endpoint keys trust_mark_type trust_chain
    trust_anchor status status_list ttl vct vct#integrity aka_vcts
  """)

  val ResponseTypes: Set[String] = Set(
    "code",
    "code id_token",
    "code id_token token",
    "code token",
    "id_token",
    "id_token token",
    "none",
    "token",
    "vp_token",
    "vp_token id_token"
  )

  val TokenTypeIds: Set[String] = Set(
    "urn:ietf:params:oauth:token-type:jwt",
    "urn:ietf:params:oauth:token-type:access_token",
    "urn:ietf:params:oauth:token-type:refresh_token",
    "urn:ietf:params:oauth:token-type:id_token",
    "urn:ietf:params:oauth:token-type:saml1",
    "urn:ietf:params:oauth:token-type:saml2"
  )
}
