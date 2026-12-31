package oidc

import java.time.Instant
import oauth.*
import oauth.jose.ClaimName
import oidc.assurance.*
import testkit.TypeSuite

class AssuranceSuite extends TypeSuite {
  rule("EvidenceDate", EvidenceDate.either)("2020-03-22")("", "2020-3-22", "2020-13-01", "2020-01-32", "2020-03-22Z")
  rule("EvidenceTime", EvidenceTime.either)(
    "2012-04-23T18:25Z",
    "2012-04-23T18:25:59Z",
    "2012-04-23T18:25:59.123Z",
    "2012-04-23T18:25+01:00"
  )("", "2012-04-23", "2012-04-23T18:25", "2012-04-23T24:00Z", "2012-04-23 18:25Z", "2012-04-23T18:25+1")
  rule("CountryCode", CountryCode.either)("DEU", "DE", "D")("", "de", "DEUT", "D1")
  rule("Base64", Base64.either)("YQ==", "YWI=", "YWJj", "+/+/")("", "YQ", "YQ=", "YW-_", "YW Jj")

  test("Base64: a large file does not fill the stack") {
    assert(Base64.either("abcd" * 1000000).isRight)
  }

  private val simple =
    """{"verification": {"trust_framework": "trust_framework_example"}, "claims": {"given_name": "Max"}}"""

  test("IdentityAssuranceClaims: one verified claim or a list, next to the other claims about a person") {
    keepsEverything[IdentityAssuranceClaims](
      s"""|{
          |  "place_of_birth": {"country": "GB", "locality": "London"},
          |  "nationalities": ["GB", "SL"],
          |  "birth_family_name": "Elba",
          |  "birth_given_name": "Idrissa",
          |  "birth_middle_name": "Akuna",
          |  "salutation": "Mr",
          |  "title": "Dr",
          |  "msisdn": "1999550123",
          |  "also_known_as": "DJ Big Driis",
          |  "verified_claims": $simple
          |}""".stripMargin
    )
    keepsEverything[IdentityAssuranceClaims](s"""{"verified_claims": [$simple, $simple]}""")
    refuses[IdentityAssuranceClaims]("""{"verified_claims": []}""", "at least one item")
    keepsEverything[Address]("""{"locality": "Leavesden", "country_code": "GBR"}""")
  }

  test("VerifiedClaims: trust_framework and claims are required, and the claims can be read as a class") {
    val claims = JsonDocument.read[VerifiedClaims](simple).flatMap(_.claimsAs[StandardClaims])
    assertEquals(claims, Right(StandardClaims(givenName = Some(GivenName("Max")))))
    refuses[VerifiedClaims]("""{"verification": {}, "claims": {}}""", "trust_framework")
    refuses[VerifiedClaims]("""{"verification": {"trust_framework": "a"}}""", "claims")
    refuses[VerifiedClaims]("""{"claims": {}}""", "verification")
  }

  test("Verification: every kind of evidence with all of its members") {
    val address = """|"formatted": "a", "street_address": "b", "locality": "c", "region": "d", "postal_code": "e",
                     |"country": "f", "country_code": "DEU"""".stripMargin
    val shared = """|"check_details": [
                    |  {"check_method": "vri", "organization": "o", "check_id": "1", "time": "2012-04-23T18:25Z"}
                    |],
                    |"attachments": [
                    |  {"desc": "scan", "type": "t", "content_type": "image/png", "content": "YWJj"},
                    |  {
                    |    "desc": "Front of id document",
                    |    "digest": {"alg": "sha-256", "value": "qC1zE5AfxylOFLrCnOIURXJUvnZwSFe5uUj8t6hdQVM="},
                    |    "url": "https://example.com/attachments/pGL9yz4hZQ",
                    |    "access_token": "ksj3n283dke",
                    |    "exp": 1676552089
                    |  }
                    |],
                    |"derived_claims": {"given_name": "Max"}""".stripMargin
    keepsEverything[Verification](
      s"""|{
          |  "trust_framework": "de_aml",
          |  "assurance_level": "substantial",
          |  "assurance_process": {
          |    "policy": "p",
          |    "procedure": "q",
          |    "assurance_details": [
          |      {
          |        "assurance_type": "evidence_validation",
          |        "assurance_classification": "score_2",
          |        "evidence_ref": [{"check_id": "1", "evidence_metadata": {"evidence_classification": "score_4"}}]
          |      }
          |    ]
          |  },
          |  "time": "2012-04-23T18:25Z",
          |  "verification_process": "f24c6f-6d3f-4ec5-973e-b0d8506f3bc7",
          |  "evidence": [
          |    {
          |      "type": "document",
          |      $shared,
          |      "document_details": {
          |        "type": "idcard",
          |        "document_number": "53554554",
          |        "serial_number": "1",
          |        "date_of_issuance": "2010-03-23",
          |        "date_of_expiry": "2020-03-22",
          |        "issuer": {"name": "Stadt Augsburg", $address, "jurisdiction": "Augsburg"}
          |      }
          |    },
          |    {
          |      "type": "electronic_record",
          |      $shared,
          |      "record": {
          |        "type": "bank_account",
          |        "created_at": "2012-04-23T18:25Z",
          |        "date_of_expiry": "2020-03-22",
          |        "source": {"name": "Bank", $address, "jurisdiction": "Augsburg"}
          |      }
          |    },
          |    {
          |      "type": "vouch",
          |      $shared,
          |      "attestation": {
          |        "type": "written_attestation",
          |        "reference_number": "6485-1619-3976-6671",
          |        "date_of_issuance": "2021-07-05",
          |        "date_of_expiry": "2022-07-05",
          |        "voucher": {
          |          "name": "Peter Crowther", "birthdate": "1963-05-02", $address, "occupation": "Vicar",
          |          "organization": "o"
          |        }
          |      }
          |    },
          |    {
          |      "type": "electronic_signature",
          |      "signature_type": "eidas_qes",
          |      "issuer": "https://qes-provider.org",
          |      "serial_number": "1",
          |      "created_at": "2012-04-23T18:25Z"
          |    },
          |    {"type": "https://example.com/new", "anything": [1, null]}
          |  ]
          |}""".stripMargin
    )
    refuses[Evidence]("""{"check_details": []}""", "type")
    refuses[Evidence]("""{"type": "document", "check_details": []}""", "at least one item")
    refuses[Evidence]("""{"type": "electronic_signature", "signature_type": "a"}""", "issuer")
  }

  test("Attachment: either in the JSON or at a URL, and not half of each") {
    val digest = """"digest": {"alg": "sha-256", "value": "YWJj"}"""
    refuses[Attachment]("""{"content_type": "image/png"}""", "either")
    refuses[Attachment]("""{"url": "https://example.com/a"}""", "either")
    refuses[Attachment](s"""{"content_type": "image/png", "content": "YWJj", $digest}""", "either")
    refuses[Attachment]("""{"content_type": "image/png", "content": "YWJj", "access_token": "tok"}""", "either")
    refuses[Attachment]("""{"content_type": "image/png", "content": "YWJj", "exp": 1676552189}""", "either")
    refuses[Attachment](s"""{"url": "http://example.com/a", $digest}""", "https URL")
    // The example of section 4.2 has an access token of null
    val external = s"""{"url": "https://example.com/a", $digest, "access_token": null, "exp": 1676552189}"""
    assertEquals(
      JsonDocument.read[Attachment](external),
      Right(
        Attachment.External(
          HttpsUrl("https://example.com/a"),
          AttachmentDigest(AssuranceIdentifier("sha-256"), Base64("YWJj")),
          exp = Some(Instant.ofEpochSecond(1676552189L))
        )
      )
    )
  }

  test("ClaimsRequest: verified claims next to the others, once or as a list") {
    val verified =
      """|{
         |  "verification": {
         |    "trust_framework": {"values": ["gold", "silver"]},
         |    "evidence": [{"type": {"value": "document"}, "document_details": {"type": null}}]
         |  },
         |  "claims": {"given_name": null, "birthdate": {"essential": true}}
         |}""".stripMargin
    val json =
      s"""{"userinfo": {"email": null, "verified_claims": $verified}, "id_token": {"verified_claims": [$verified, $verified]}}"""
    keepsEverything[ClaimsRequest](json)
    val request = JsonDocument.read[ClaimsRequest](json)
    assertEquals(request.map(_.userinfo), Right(Some(Map(ClaimName.Email -> ClaimRequest.Voluntary))))
    assertEquals(request.map(_.idToken), Right(None))
    assertEquals(request.map(_.verifiedIdToken.map(_.size)), Right(Some(2)))
    keepsEverything[ClaimsRequest]("""{"userinfo": {}}""")
    refuses[ClaimsRequest]("""{"userinfo": {"verified_claims": {"claims": {}}}}""", "verification")
  }

  test("the metadata of a server and a client") {
    keepsEverything[OpenIdMetadata](
      """|{
         |  "subject_types_supported": ["public"],
         |  "id_token_signing_alg_values_supported": ["ES256"],
         |  "trust_frameworks_supported": ["nist_800_63A"],
         |  "claims_in_verified_claims_supported": ["given_name", "place_of_birth"],
         |  "evidence_supported": ["document", "electronic_record", "vouch", "electronic_signature"],
         |  "documents_supported": ["idcard", "passport"],
         |  "documents_check_methods_supported": ["pipp"],
         |  "electronic_records_supported": ["secure_mail"],
         |  "attachments_supported": ["external", "embedded"],
         |  "digest_algorithms_supported": ["sha-256"]
         |}""".stripMargin
    )
    keepsEverything[OpenIdRegistration]("""{"digest_algorithm": "sha-256"}""")
  }
}
