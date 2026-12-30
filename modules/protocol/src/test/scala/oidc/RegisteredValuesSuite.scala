package oidc

import munit.FunSuite
import testkit.RegisteredValues
import oauth.*
import oauth.jose.*
import oauth.pkce.*

/** Compares the constants with the lists of IANA, in both directions: none is missing, and none is misspelt. */
class RegisteredValuesSuite extends FunSuite {

  // At run time a refined type is its text, so each constant is a method that returns a String.
  private def constants(companions: AnyRef*): Set[String] =
    companions
      .flatMap(companion => companion.getClass.getDeclaredMethods.toList.map(method => (companion, method)))
      .filter((_, method) =>
        method.getName.headOption.exists(_.isUpper) && method.getParameterCount == 0 &&
          (method.getReturnType eq classOf[String])
      )
      .map((companion, method) => String.valueOf(method.invoke(companion)))
      .toSet

  private def registered(name: String, companions: AnyRef*)(values: Set[String])(notRegistered: String*): Unit =
    test(s"$name has every registered value") {
      val declaredConstants = constants(companions*)
      assertEquals(values -- declaredConstants, Set.empty[String], "missing")
      assertEquals(declaredConstants -- values, notRegistered.toSet, "not registered")
    }

  registered("ErrorCode", ErrorCode, OidcErrorCode)(RegisteredValues.ErrorCodes)(
    "expired_login_hint_token",
    "unknown_user_id",
    "missing_user_code",
    "invalid_user_code",
    "invalid_binding_message",
    "transaction_failed",
    "unmet_authentication_requirements",
    "invalid_credential_request",
    "unknown_credential_configuration",
    "unknown_credential_identifier",
    "invalid_proof",
    "invalid_nonce",
    "invalid_encryption_parameters",
    "credential_request_denied",
    "invalid_transaction_id",
    "invalid_transaction_data",
    "invalid_notification_id",
    "invalid_notification_request",
    "unsupported_method_type",
    "invalid_resource_id",
    "invalid_grant_id",
    "use_attestation_challenge",
    "use_fresh_attestation",
    "invalid_client_attestation"
  )
  registered("ParameterName", ParameterName)(RegisteredValues.ParameterNames)(
    "token",
    "token_type_hint",
    "post_logout_redirect_uri",
    "logout_hint",
    "client_notification_token",
    "login_hint_token",
    "binding_message",
    "user_code",
    "requested_expiry",
    "auth_req_id",
    "claim_token_format",
    "claims_redirect_uri",
    "target_link_uri",
    "sid",
    "logout_token",
    "trust_anchor",
    "entity_type",
    "trust_marked",
    "trust_mark_type",
    "trust_mark",
    "intermediate",
    "response",
    "issuer_state",
    "pre-authorized_code",
    "tx_code",
    "wallet_metadata",
    "device_secret",
    "credential_offer",
    "credential_offer_uri",
    "grant_id",
    "grant_management_action"
  )
  registered("ClaimName", ClaimName)(RegisteredValues.ClaimNames)(
    "urn:openid:params:jwt:claim:auth_req_id",
    "urn:openid:params:jwt:claim:rt_hash",
    "s_hash",
    "ds_hash",
    "challenge",
    "attested_keys",
    "key_storage",
    "user_authentication",
    "certification",
    "wallet_name",
    "wallet_link"
  )
  registered("JoseHeaderName", JoseHeaderName)(RegisteredValues.HeaderNames)("key_attestation")
  registered("JwkMemberName", JwkMemberName)(RegisteredValues.KeyMembers)()
  registered("TokenType", TokenType)(RegisteredValues.TokenTypes)()
  registered("TokenTypeHint", TokenTypeHint)(RegisteredValues.TokenTypeHints)()
  registered("TokenTypeId", TokenTypeId)(RegisteredValues.TokenTypeIds)("urn:openid:params:token-type:device-secret")
  registered("ClientAuthenticationMethod", ClientAuthenticationMethod)(RegisteredValues.ClientAuthenticationMethods)(
    "attest_jwt_client_auth",
    "attest_jwt_client_auth_dpop",
    "spiffe_jwt",
    "spiffe_x509",
    "spiffe_wit"
  )
  registered("CodeChallengeMethod", CodeChallengeMethod)(RegisteredValues.CodeChallengeMethods)()
  registered("Amr", Amr)(RegisteredValues.AuthenticationMethods)()
  registered("JwsAlgorithm", JwsAlgorithm)(RegisteredValues.SigningAlgorithms)()
  registered("JweAlgorithm", JweAlgorithm)(RegisteredValues.KeyEncryptionAlgorithms)()
  registered("JweEncryption", JweEncryption)(RegisteredValues.ContentEncryptionAlgorithms)()
  registered("JweCompression", JweCompression)(RegisteredValues.CompressionAlgorithms)()
  registered("KeyType", KeyType)(RegisteredValues.KeyTypes)()
  registered("KeyCurve", KeyCurve)(RegisteredValues.KeyCurves)()
  registered("KeyUse", KeyUse)(RegisteredValues.KeyUses)()
  registered("KeyOperation", KeyOperation)(RegisteredValues.KeyOperations)()

  test("ResponseType has every registered value") {
    import ResponseType.*
    val expectedResponseTypes = Set(
      Code,
      Token,
      IdToken,
      CodeToken,
      CodeIdToken,
      IdTokenToken,
      CodeIdTokenToken,
      NoResponse,
      VpToken,
      VpTokenIdToken
    )
    assertEquals(expectedResponseTypes, RegisteredValues.ResponseTypes.flatMap(ResponseType.either(_).toOption))
  }
}
