package oauth

import java.time.Instant
import oauth.attestation.*
import oauth.jose.ClaimName
import oauth.metadata.{AuthorizationServerMetadata, ProtectedResourceMetadata}
import oauth.registration.ClientMetadata
import testkit.TypeSuite

class AttestationSuite extends TypeSuite {
  test("the credentials do not print their value") {
    hidesItsValue(ClientAttestation.either("a.b.c"), ClientAttestationProof.either("a.b.c"))
  }

  test("ClientAttestationClaims: the example of section 4, and a wallet attestation without an iat") {
    val key  = """"cnf": {"jwk": {"kty": "EC", "use": "sig", "crv": "P-256", "x": "VcKV", "y": "f-E-"}}"""
    val json = s"""{"sub": "https://client.example.com", "iat": 1772487595, "exp": 2529866394, $key}"""
    keepsEverything[ClientAttestationClaims](json)
    assertEquals(
      JsonDocument.read[ClientAttestationClaims](json).map(_.exp),
      Right(Instant.ofEpochSecond(2529866394L))
    )
    keepsEverything[ClientAttestationClaims](
      s"""|{
          |  "iss": "https://wallet-provider.example.com",
          |  "sub": "https://wallet.example.org",
          |  "wallet_name": "Wallet Solution X by Wonderland State Department",
          |  "wallet_link": "https://example.com/wallet/detail_info.html",
          |  "nbf": 1300815780,
          |  "exp": 1300819380,
          |  $key
          |}""".stripMargin
    )
    refuses[ClientAttestationClaims](s"""{"sub": "a", $key}""", "exp")
    refuses[ClientAttestationClaims]("""{"sub": "a", "exp": 1}""", "cnf")
  }

  test("ClientAttestationProofClaims: the example of section 5.1") {
    keepsEverything[ClientAttestationProofClaims](
      """|{
         |  "aud": "https://as.example.com",
         |  "jti": "d25d00ab-552b-46fc-ae19-98f440f25064",
         |  "iat": 1772487595,
         |  "challenge": "5c1a9e10-29ff-4c2b-ae73-57c0957c09c4"
         |}""".stripMargin
    )
    refuses[ClientAttestationProofClaims]("""{"aud": "https://as.example.com", "iat": 1}""", ClaimName.Jti)
    // It has one receiver only
    refuses[ClientAttestationProofClaims]("""{"aud": ["https://as.example.com"], "iat": 1, "jti": "a"}""", "expected")
  }

  test("AttestationChallengeResponse: the example of section 6.3, and one for something else") {
    keepsEverything[AttestationChallengeResponse]("""{"attestation_challenge": "AYjcyMzY3ZDhiNmJkNTZ"}""")
    keepsEverything[AttestationChallengeResponse]("{}")
  }

  test("the metadata of servers, APIs and clients (sections 8 and 9)") {
    val algorithms = """|"client_attestation_signing_alg_values_supported": ["ES256"],
                        |"client_attestation_pop_signing_alg_values_supported": ["ES256"],
                        |"client_attestation_pop_methods_supported": """.stripMargin
    val methods = s"""$algorithms ["attestation_pop_jwt", "dpop_combined", "none"]"""
    val server  = """"issuer": "https://as.example", "response_types_supported": ["code"]"""
    keepsEverything[AuthorizationServerMetadata](
      s"""{$server, "challenge_endpoint": "https://as.example/challenge", $methods}"""
    )
    keepsEverything[ProtectedResourceMetadata](
      s"""{"resource": "https://api.example", "challenge_endpoint": "https://api.example/challenge", $methods}"""
    )
    keepsEverything[ClientMetadata](s"""{"token_endpoint_auth_method": "attest_jwt_client_auth", $methods}""")
    // Section 7.6: a server must not send an empty list
    refuses[AuthorizationServerMetadata](s"""{$server, $algorithms []}""", "at least one item")
  }
}
