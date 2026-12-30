package oidc

import oauth.*
import oidc.issuance.*
import testkit.TypeSuite

class IssuanceSuite extends TypeSuite {
  test("the credentials do not print their value") {
    hidesItsValue(
      PreAuthorizedCode.either("oaKazRN8I0IbtZ0C7JuMn5"),
      TransactionCodeValue.either("4937"),
      CredentialRequestProof.either("a.b.c"),
      KeyAttestation.either("a.b.c")
    )
  }

  test("CredentialOffer: the examples of section 4.1") {
    val offerPrefix =
      """"credential_issuer": "https://credential-issuer.example.com", "credential_configuration_ids": """
    val code  = """"pre-authorized_code": "oaKazRN8I0IbtZ0C7JuMn5""""
    val grant = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    keepsEverything[CredentialOffer](
      s"""|{
          |  $offerPrefix ["UniversityDegreeCredential", "org.iso.18013.5.1.mDL"],
          |  "grants": {
          |    "authorization_code": {
          |      "issuer_state": "eyJhbGciOiJSU0Et...FYUaBy",
          |      "authorization_server": "https://as.example"
          |    },
          |    "$grant": {
          |      $code,
          |      "tx_code": {"length": 4, "input_mode": "numeric", "description": "Sent via e-mail"},
          |      "authorization_server": "https://as.example"
          |    }
          |  }
          |}""".stripMargin
    )
    // An empty tx_code still means that a code is needed, so it must not get lost
    val empty = s"""{$offerPrefix ["a"], "grants": {"$grant": {$code, "tx_code": {}}}}"""
    keepsEverything[CredentialOffer](empty)
    val txCode = JsonDocument.read[CredentialOffer](empty).map(_.grants.flatMap(_.preAuthorizedCode).flatMap(_.txCode))
    assertEquals(txCode, Right(Some(TransactionCode())))
    refuses[CredentialOffer](s"""{$offerPrefix []}""", "at least one item")
    refuses[CredentialOffer](s"""{$offerPrefix ["a"], "grants": {"$grant": {}}}""", "pre-authorized_code")
  }

  test("Oid4vcAuthorizationDetail: an entry of authorization_details, in the request and in the token response") {
    val json =
      """|{
         |  "type": "openid_credential",
         |  "credential_configuration_id": "UniversityDegreeCredential",
         |  "claims": [{"path": ["credentialSubject", "given_name"], "mandatory": true}],
         |  "credential_identifiers": ["CivilEngineeringDegree-2023", "ElectricalEngineeringDegree-2023"]
         |}""".stripMargin
    val entry = JsonObject.either(json).flatMap(AuthorizationDetail.either)
    assertEquals(entry.map(_.detailType), Right(Oid4vcAuthorizationDetail.Type))
    val detail = entry.flatMap(_.as[Oid4vcAuthorizationDetail])
    assertEquals(detail.map(_.credentialIdentifiers.map(_.size)), Right(Some(2)))
    assertEquals(detail.map(found => members(found.toAuthorizationDetail.content.json)), Right(members(json)))
  }

  test("ClaimPathPart: a name, every item, or one item (appendix C)") {
    val json = """{"path": ["degrees", null, "type", 0]}"""
    keepsEverything[ClaimsDescription](json)
    assertEquals(
      JsonDocument.read[ClaimsDescription](json).map(_.path),
      Right(
        NonEmptyList(
          ClaimPathPart.Name("degrees"),
          ClaimPathPart.EveryItem,
          ClaimPathPart.Name("type"),
          ClaimPathPart.Item(ItemIndex(0))
        )
      )
    )
    refuses[ClaimsDescription]("""{"path": []}""", "at least one item")
    refuses[ClaimsDescription]("""{"path": [-1]}""", "positive or zero")
    refuses[ClaimsDescription]("""{"path": [true]}""", "")
  }

  private val encryption =
    """"credential_response_encryption": {"jwk": {"kty": "EC", "alg": "ECDH-ES"}, "enc": "A128GCM", "zip": "DEF"}"""

  test("CredentialRequest: asks by identifier or by configuration, with proofs of one type (section 8.2)") {
    val identifier = """"credential_identifier": "CivilEngineeringDegree-2023""""
    val name       = """"credential_configuration_id": "org.iso.18013.5.1.mDL""""
    val proofs     = List(
      """{"jwt": ["a.b.c", "d.e.f"]}""",
      """{"di_vp": [{"type": ["VerifiablePresentation"], "proof": [{"nonce": "a"}]}]}""",
      """{"attestation": ["a.b.c"]}""",
      """{"new_type": ["a", {"b": 1}]}"""
    )
    keepsEverything[CredentialRequest](s"""{$identifier}""")
    for (proof <- proofs) keepsEverything[CredentialRequest](s"""{$name, "proofs": $proof, $encryption}""")

    refuses[CredentialRequest]("{}", "either")
    refuses[CredentialRequest](s"""{$identifier, $name}""", "either")
    refuses[CredentialRequest](s"""{$name, "proofs": {}}""", "exactly one type")
    refuses[CredentialRequest](
      s"""{$name, "proofs": {"jwt": ["a.b.c"], "attestation": ["a.b.c"]}}""",
      "exactly one type"
    )
    refuses[CredentialRequest](s"""{$name, "proofs": {"jwt": []}}""", "at least one item")
    refuses[CredentialRequest](s"""{$name, "proofs": {"jwt": ["a"]}}""", "JWT")
    refuses[CredentialRequest](
      s"""{$name, "proofs": {"attestation": ["a.b.c", "a.b.c"]}}""",
      "exactly one key attestation"
    )
  }

  test("CredentialResponse: the credentials, or when to ask again (section 8.3)") {
    keepsEverything[CredentialResponse](
      """{"credentials": [{"credential": "LUpixVCWJk0eOt4CXQe1NXK"}, {"credential": {"a": 1}}], "notification_id": "3fwe98js"}"""
    )
    keepsEverything[CredentialResponse]("""{"transaction_id": "8xLOxBtZp8", "interval": 3600}""")
    refuses[CredentialResponse]("{}", "either")
    refuses[CredentialResponse]("""{"credentials": []}""", "at least one item")
    refuses[CredentialResponse]("""{"transaction_id": "8xLOxBtZp8"}""", "either")
    refuses[CredentialResponse]("""{"transaction_id": "8xLOxBtZp8", "interval": 0}""", "positive")
    refuses[CredentialResponse](
      """{"credentials": [{"credential": "a"}], "transaction_id": "b", "interval": 1}""",
      "either"
    )
    refuses[CredentialResponse]("""{"transaction_id": "a", "interval": 1, "notification_id": "b"}""", "either")
  }

  test("the nonce, deferred and notification messages") {
    keepsEverything[NonceResponse]("""{"c_nonce": "wKI4LT17ac15ES9bw8ac4"}""")
    keepsEverything[DeferredCredentialRequest](s"""{"transaction_id": "8xLOxBtZp8", $encryption}""")
    for (event <- List("credential_accepted", "credential_failure", "credential_deleted"))
      keepsEverything[NotificationRequest](
        s"""{"notification_id": "3fwe98js", "event": "$event", "event_description": "Storage failed."}"""
      )
    refuses[NotificationRequest]("""{"notification_id": "a", "event": "credential_lost"}""", "credential_accepted")
  }

  test("the claims of a key proof and of a key attestation (appendixes D.1 and F.1)") {
    keepsEverything[CredentialRequestProofClaims](
      """{"iss": "s6BhdRkqt3", "aud": "https://server.example.com", "iat": 1659145924, "nonce": "tZignsnFbp"}"""
    )
    keepsEverything[KeyAttestationClaims](
      """|{
         |  "iat": 1516247022,
         |  "exp": 1541493724,
         |  "key_storage": ["iso_18045_moderate"],
         |  "user_authentication": ["iso_18045_moderate"],
         |  "attested_keys": [{"kty": "EC", "crv": "P-256", "x": "TCAE", "y": "ZxjiWW"}],
         |  "certification": "https://wallet.example/certificate",
         |  "nonce": "tZignsnFbp",
         |  "status": {"status_list": {"idx": 412, "uri": "https://example.com/statuslists/1"}}
         |}""".stripMargin
    )
    refuses[KeyAttestationClaims]("""{"iat": 1, "attested_keys": []}""", "at least one item")
  }

  // Appendix I.1. There, `jwks` is a list, while section 12.2.4 asks for a JSON Web Key Set, which is an object
  private val metadata =
    """|{
       |  "credential_issuer": "https://credential-issuer.example.com",
       |  "authorization_servers": [
       |    "https://server.example.com"
       |  ],
       |  "credential_endpoint": "https://credential-issuer.example.com/credential",
       |  "nonce_endpoint": "https://credential-issuer.example.com/nonce",
       |  "deferred_credential_endpoint": "https://credential-issuer.example.com/deferred_credential",
       |  "notification_endpoint": "https://credential-issuer.example.com/notification",
       |  "credential_request_encryption": {
       |    "jwks": {
       |      "keys": [
       |        {
       |          "kty": "EC",
       |          "kid": "ac",
       |          "use": "enc",
       |          "crv": "P-256",
       |          "alg": "ECDH-ES",
       |          "x": "YO4epjifD-KWeq1sL2tNmm36BhXnkJ0He-WqMYrp9Fk",
       |          "y": "Hekpm0zfK7C-YccH5iBjcIXgf6YdUvNUac_0At55Okk"
       |        }
       |      ]
       |    },
       |    "enc_values_supported": [
       |      "A128GCM"
       |    ],
       |    "zip_values_supported": [
       |      "DEF"
       |    ],
       |    "encryption_required": true
       |  },
       |  "credential_response_encryption": {
       |    "alg_values_supported": [
       |      "ECDH-ES"
       |    ],
       |    "enc_values_supported": [
       |      "A128GCM"
       |    ],
       |    "zip_values_supported": [
       |      "DEF"
       |    ],
       |    "encryption_required": true
       |  },
       |  "batch_credential_issuance": {
       |    "batch_size": 10
       |  },
       |  "display": [
       |    {
       |      "name": "Example University",
       |      "locale": "en-US",
       |      "logo": {
       |        "uri": "https://university.example.edu/public/logo.png",
       |        "alt_text": "a square logo of a university"
       |      }
       |    },
       |    {
       |      "name": "Example Université",
       |      "locale": "fr-FR",
       |      "logo": {
       |        "uri": "https://university.example.edu/public/logo.png",
       |        "alt_text": "Un logo universitaire carré"
       |      }
       |    }
       |  ],
       |  "credential_configurations_supported": {
       |    "SD_JWT_VC_example_in_OpenID4VCI": {
       |      "format": "dc+sd-jwt",
       |      "scope": "SD_JWT_VC_example_in_OpenID4VCI",
       |      "credential_signing_alg_values_supported": [
       |        "ES256"
       |      ],
       |      "cryptographic_binding_methods_supported": [
       |        "jwk"
       |      ],
       |      "proof_types_supported": {
       |        "jwt": {
       |          "proof_signing_alg_values_supported": [
       |            "ES256"
       |          ],
       |          "key_attestations_required": {
       |            "key_storage": [
       |              "iso_18045_moderate"
       |            ],
       |            "user_authentication": [
       |              "iso_18045_moderate"
       |            ]
       |          }
       |        }
       |      },
       |      "vct": "SD_JWT_VC_example_in_OpenID4VCI",
       |      "credential_metadata": {
       |        "display": [
       |          {
       |            "name": "IdentityCredential",
       |            "locale": "en-US",
       |            "logo": {
       |              "uri": "https://university.example.edu/public/logo_credential.png",
       |              "alt_text": "a square logo of a university credential"
       |            },
       |            "description": "A credential that signals the membership of a university",
       |            "background_color": "#12107c",
       |            "text_color": "#FFFFFF"
       |          }
       |        ],
       |        "claims": [
       |          {
       |            "path": [
       |              "given_name"
       |            ],
       |            "display": [
       |              {
       |                "name": "Given Name",
       |                "locale": "en-US"
       |              },
       |              {
       |                "name": "Vorname",
       |                "locale": "de-DE"
       |              }
       |            ]
       |          },
       |          {
       |            "path": [
       |              "address",
       |              "street_address"
       |            ]
       |          },
       |          {
       |            "path": [
       |              "address",
       |              "locality"
       |            ]
       |          }
       |        ]
       |      }
       |    }
       |  }
       |}""".stripMargin

  test("CredentialIssuerMetadata: the example of appendix I.1, also when it is signed") {
    keepsEverything[CredentialIssuerMetadata](metadata)
    val signature =
      """{"iss": "https://signer.example", "sub": "https://credential-issuer.example.com", "iat": 1, "exp": 2, """
    keepsEverything[SignedIssuerMetadataClaims](metadata.replaceFirst("\\{", signature))
    refuses[CredentialIssuerMetadata](metadata.replace("\"batch_size\": 10", "\"batch_size\": 1"), "2")
    refuses[CredentialIssuerMetadata](metadata.replace("\"credential_endpoint\"", "\"other\""), "credential_endpoint")
  }

  test("CredentialConfiguration: the members of the other formats (appendix A)") {
    keepsEverything[CredentialConfiguration](
      """|{
         |  "format": "mso_mdoc",
         |  "doctype": "org.iso.18013.5.1.mDL",
         |  "cryptographic_binding_methods_supported": ["cose_key"],
         |  "credential_signing_alg_values_supported": [-7, -9],
         |  "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"], "key_attestations_required": {}}}
         |}""".stripMargin
    )
    keepsEverything[CredentialConfiguration](
      """|{
         |  "format": "ldp_vc",
         |  "credential_definition": {"@context": ["https://www.w3.org/2018/credentials/v1"], "type": ["VerifiableCredential"]}
         |}""".stripMargin
    )
  }
}
