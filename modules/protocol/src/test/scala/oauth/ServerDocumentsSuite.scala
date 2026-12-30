package oauth

import oauth.device.*
import oauth.metadata.AuthorizationServerMetadata
import oauth.par.*
import oauth.registration.*
import testkit.{RegisteredMembers, TypeSuite}

/** The JSON of the authorization server and of the clients that register there. */
class ServerDocumentsSuite extends TypeSuite {
  test("every registered member is read and written again") {
    keepsEverything[AuthorizationServerMetadata](RegisteredMembers.AuthorizationServer)
    keepsEverything[ClientMetadata](RegisteredMembers.Client)
    keepsEverything[ClientRegistrationResponse](RegisteredMembers.ClientRegistration)
    refuses[AuthorizationServerMetadata]("""{"issuer":"https://as.example"}""", "response_types_supported")
  }

  test("TokenResponse") {
    keepsEverything[TokenResponse]("""{"access_token":"t","token_type":"bearer"}""")
    keepsEverything[TokenResponse](
      """{"access_token":"t","token_type":"DPoP","expires_in":3600,"refresh_token":"r","scope":"a b",
        |"issued_token_type":"urn:ietf:params:oauth:token-type:jwt",
        |"authorization_details":[{"type":"payment","amount":{"value":1}}],"ace_profile":"coap_oscore",
        |"cnf":{"kid":"k"},"rs_cnf":{"kid":"r"},"pct":"p","upgraded":true}""".stripMargin
    )
    refuses[TokenResponse]("""{"token_type":"bearer"}""", "access_token")
    refuses[TokenResponse]("""{"access_token":"","token_type":"bearer"}""", "Should be printable ASCII")
    refuses[TokenResponse]("""{"access_token":null,"token_type":"bearer"}""", "expected")
    refuses[TokenResponse](
      """{"access_token":"t","token_type":"bearer","expires_in":-1}""",
      "Should be positive or zero"
    )
    refuses[TokenResponse]("""{"access_token":"t","token_type":"bearer","scope":""}""", "Should be printable ASCII")
    refuses[TokenResponse]("""{"access_token":"t","token_type":"b","authorization_details":[{}]}""", "type")
    refuses[TokenResponse]("""{"access_token":"t","token_type":"b","authorization_details":["a"]}""", "JSON object")
  }

  test("a refused document is not quoted, and a read one hides its tokens") {
    val invalidTokenResponse = JsonDocument.read[TokenResponse]("""{"access_token":"s3cr3t\n","token_type":"bearer"}""")
    assert(invalidTokenResponse.isLeft && !invalidTokenResponse.toString.contains("s3cr3t"), invalidTokenResponse)
    val validTokenResponse =
      JsonDocument.read[TokenResponse](
        """{"access_token":"s3cr3t","token_type":"bearer","refresh_token":"s3cr3t","pct":"s3cr3t"}"""
      )
    assert(validTokenResponse.isRight && !validTokenResponse.toString.contains("s3cr3t"), validTokenResponse)
    assert(!munitPrint(validTokenResponse).contains("s3cr3t"))
  }

  test("device login and pushed requests, with the examples of their RFCs") {
    keepsEverything[DeviceAuthorizationResponse](
      """{"device_code":"GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS","user_code":"WDJB-MJHT",
        |"verification_uri":"https://example.com/device",
        |"verification_uri_complete":"https://example.com/device?user_code=WDJB-MJHT",
        |"expires_in":1800,"interval":5}""".stripMargin
    )
    keepsEverything[PushedAuthorizationResponse](
      """{"request_uri":"urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c","expires_in":60}"""
    )
  }

  test("values inside documents are checked, and unknown members skipped") {
    def metadata(more: String) = s"""{"issuer":"https://as.example","response_types_supported":["code"]$more}"""
    assert(JsonDocument.read[AuthorizationServerMetadata](metadata(""","x_custom":{"a":[1]}""")).isRight)
    refuses[AuthorizationServerMetadata](
      metadata(""","jwks_uri":"http://as.example/jwks""" + "\""),
      "Should be an https URL"
    )
    refuses[AuthorizationServerMetadata](metadata(""","scopes_supported":["a b"]"""), "without spaces")
    refuses[AuthorizationServerMetadata](metadata(""","mtls_endpoint_aliases":{"token_endpoint":"x"}"""), "https URL")
  }

  test("response_modes of a client (FAPI 2.0 Message Signing section 5.3.3)") {
    keepsEverything[ClientMetadata]("""{"response_modes":["jwt","form_post.jwt"]}""")
  }

  test("what attestation adds to the metadata of servers and clients (sections 8 and 9)") {
    val algorithms = """|"client_attestation_signing_alg_values_supported": ["ES256"],
                        |"client_attestation_pop_signing_alg_values_supported": ["ES256"],
                        |"client_attestation_pop_methods_supported": """.stripMargin
    val methods = s"""$algorithms ["attestation_pop_jwt", "dpop_combined", "none"]"""
    val server  = """"issuer": "https://as.example", "response_types_supported": ["code"]"""
    keepsEverything[AuthorizationServerMetadata](
      s"""{$server, "challenge_endpoint": "https://as.example/challenge", $methods}"""
    )
    keepsEverything[ClientMetadata](s"""{"token_endpoint_auth_method": "attest_jwt_client_auth", $methods}""")
    // Section 7.6: a server must not send an empty list
    refuses[AuthorizationServerMetadata](s"""{$server, $algorithms []}""", "at least one item")
  }
}
