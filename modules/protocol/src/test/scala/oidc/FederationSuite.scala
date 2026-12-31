package oidc

import oauth.*
import oauth.jose.SignedJwt
import oauth.registration.ClientMetadata
import oidc.federation.*
import testkit.TypeSuite

class FederationSuite extends TypeSuite {
  rule("EntityId", EntityId.either)("https://umu.se", "https://example.com:8443/a")(
    "",
    "http://umu.se",
    "https://umu.se?a",
    "https://umu.se#a"
  )
  rule("DomainConstraint", DomainConstraint.either)("example.com", ".example.com", "localhost")(
    "",
    ".",
    "a..b",
    "https://example.com",
    "*.example.com",
    "example.com."
  )

  test("DomainConstraint: a leading dot means the hosts below, and not the domain itself (section 6.2.2)") {
    val domain = DomainConstraint(".example.com")
    assert(domain.allows("host.example.com") && domain.allows("my.Host.example.COM"))
    assert(!domain.allows("example.com") && !domain.allows("badexample.com") && !domain.allows(".example.com"))
    val host = DomainConstraint("host.example.com")
    assert(host.allows("Host.example.com") && !host.allows("my.host.example.com"))
  }

  test("NamingConstraints: excluded wins over permitted, and missing permitted allows the rest (section 6.2.2)") {
    val constraints = NamingConstraints(
      permitted = Some(List(DomainConstraint(".example.com"))),
      excluded = Some(List(DomainConstraint("east.example.com")))
    )
    assert(constraints.allows("west.example.com"))
    assert(!constraints.allows("east.example.com"))
    assert(!constraints.allows("example.com"))
    assert(!constraints.allows("other.org"))
    assert(NamingConstraints().allows("any.example"))
    assert(!NamingConstraints(permitted = Some(Nil)).allows("any.example"))
    assert(!NamingConstraints(excluded = Some(List(DomainConstraint(".evil.example")))).allows("a.evil.example"))
    assert(NamingConstraints(excluded = Some(List(DomainConstraint(".evil.example")))).allows("good.example"))
  }

  // Figure 2, without its `jti`, which `crit` says is not one of the claims of the specification
  private val statement =
    """|{
       |  "iss": "https://feide.no",
       |  "sub": "https://ntnu.no",
       |  "iat": 1516239022,
       |  "exp": 1516843822,
       |  "jwks": {
       |    "keys": [
       |      {
       |        "kty": "RSA",
       |        "alg": "RS256",
       |        "use": "sig",
       |        "kid": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
       |        "n": "vHOJrp-zLST7FwvzAwelR9Vo...",
       |        "e": "AQAB"
       |      }
       |    ]
       |  },
       |  "metadata": {
       |    "openid_provider": {
       |      "issuer": "https://ntnu.no",
       |      "organization_name": "NTNU"
       |    },
       |    "oauth_client": {
       |      "organization_name": "NTNU"
       |    }
       |  },
       |  "metadata_policy": {
       |    "openid_provider": {
       |      "id_token_signing_alg_values_supported": {
       |        "subset_of": [
       |          "RS256",
       |          "RS384",
       |          "RS512"
       |        ]
       |      },
       |      "op_policy_uri": {
       |        "regexp": "^https://[\\w-]+\\.example\\.com/[\\w-]+\\.html"
       |      }
       |    },
       |    "oauth_client": {
       |      "grant_types": {
       |        "one_of": [
       |          "authorization_code",
       |          "client_credentials"
       |        ]
       |      }
       |    }
       |  },
       |  "constraints": {
       |    "max_path_length": 2
       |  },
       |  "crit": [
       |    "jti"
       |  ],
       |  "metadata_policy_crit": [
       |    "regexp"
       |  ],
       |  "source_endpoint": "https://feide.no/federation_api/fetch"
       |}""".stripMargin

  test("EntityStatementClaims: the example of section 3.1") {
    keepsEverything[EntityStatementClaims](statement)
    val claims = JsonDocument.read[EntityStatementClaims](statement)
    assertEquals(claims.map(_.isEntityConfiguration), Right(false))
    val client = claims.map(_.metadata.flatMap(_.read[ClientMetadata](EntityType.Client)))
    assertEquals(client, Right(Some(Right(ClientMetadata(organizationName = Some(DisplayText("NTNU")))))))
    assertEquals(claims.map(_.metadata.flatMap(_.read[ClientMetadata](EntityType.OpenIdRelyingParty))), Right(None))
  }

  private val required = """"iss": "https://a.example", "sub": "https://a.example", "iat": 1, "exp": 2"""

  test("EntityStatementClaims: the claims of a trust anchor and of a registration") {
    val json =
      s"""|{
          |  $required,
          |  "jwks": {"keys": []},
          |  "authority_hints": ["https://b.example"],
          |  "trust_anchor_hints": ["https://c.example"],
          |  "trust_marks": [{"trust_mark_type": "https://refeds.org/sirtfi", "trust_mark": "a.b.c"}],
          |  "trust_mark_issuers": {
          |    "https://openid.net/certification/op": [],
          |    "https://refeds.org/sirtfi": ["https://swamid.se"]
          |  },
          |  "trust_mark_owners": {
          |    "https://refeds.org/sirtfi": {"sub": "https://refeds.org/sirtfi", "jwks": {"keys": [{"kty": "RSA"}]}}
          |  },
          |  "aud": "https://b.example",
          |  "trust_anchor": "https://c.example"
          |}""".stripMargin
    keepsEverything[EntityStatementClaims](json)
    assertEquals(JsonDocument.read[EntityStatementClaims](json).map(_.isEntityConfiguration), Right(true))
  }

  test("EntityStatementClaims: refuses a missing claim, and the empty lists that the specification forbids") {
    refuses[EntityStatementClaims]("""{"iss": "https://a.example", "sub": "https://a.example", "iat": 1}""", "exp")
    for (name <- List("authority_hints", "trust_anchor_hints", "crit", "metadata_policy_crit"))
      refuses[EntityStatementClaims](s"""{$required, "$name": []}""", "at least one item")
    refuses[EntityStatementClaims](s"""{$required, "constraints": {"max_path_length": -1}}""", "positive or zero")
  }

  test("Constraints: the example of section 6.2, and an empty list of entity types") {
    keepsEverything[Constraints](
      """|{
         |  "max_path_length": 2,
         |  "naming_constraints": {"permitted": [".example.com"], "excluded": ["east.example.com"]},
         |  "allowed_entity_types": ["openid_provider", "openid_relying_party"]
         |}""".stripMargin
    )
    keepsEverything[Constraints]("""{"allowed_entity_types": []}""")
  }

  test("FederationEntityMetadata: every member") {
    val names =
      List("fetch", "list", "resolve", "trust_mark_status", "trust_mark_list", "trust_mark", "historical_keys")
    val endpoints = names.map(name => s""""federation_${name}_endpoint": "https://a.example/$name"""")
    val methods   = names.map(name => s""""federation_${name}_endpoint_auth_methods": ["none", "private_key_jwt"]""")
    keepsEverything[FederationEntityMetadata](
      s"""|{
          |  ${(endpoints ++ methods).mkString(",")},
          |  "endpoint_auth_signing_alg_values_supported": ["ES256"],
          |  "organization_name": "Ovulo Mushroom",
          |  "display_name": "Ovulo",
          |  "description": "Mushrooms",
          |  "keywords": ["mushroom"],
          |  "contacts": ["ops@a.example"],
          |  "logo_uri": "https://a.example/logo.png",
          |  "policy_uri": "https://a.example/policy",
          |  "information_uri": "https://a.example/info",
          |  "organization_uri": "https://a.example"
          |}""".stripMargin
    )
  }

  test("trust marks and their delegation (section 7)") {
    val json =
      s"""|{
          |  "iss": "https://a.example",
          |  "sub": "https://b.example",
          |  "trust_mark_type": "https://refeds.org/sirtfi",
          |  "iat": 1579621160,
          |  "exp": 1579621161,
          |  "ref": "https://refeds.org/sirtfi"
          |}""".stripMargin
    keepsEverything[TrustMarkDelegationClaims](json)
    keepsEverything[TrustMarkClaims](
      json.replace("\"exp\"", "\"logo_uri\": \"https://a.example/logo.png\", \"delegation\": \"a.b.c\", \"exp\"")
    )
    refuses[TrustMarkClaims](json.replace("trust_mark_type", "id"), "trust_mark_type")
    keepsEverything[TrustMarkStatusClaims](
      """{"iss": "https://www.agid.gov.it", "trust_mark": "a.b.c", "iat": 1759897995, "status": "active"}"""
    )
  }

  test("ResolveResponseClaims: with the metadata and the trust chain") {
    val json =
      s"""|{
          |  $required,
          |  "aud": "https://b.example",
          |  "metadata": {"openid_provider": {"issuer": "https://a.example"}},
          |  "trust_marks": [{"trust_mark_type": "t", "trust_mark": "a.b.c"}],
          |  "trust_chain": ["a.b.c", "d.e.f"]
          |}""".stripMargin
    keepsEverything[ResolveResponseClaims](json)
    assertEquals(
      JsonDocument.read[ResolveResponseClaims](json).map(_.trustChain),
      Right(List(SignedJwt("a.b.c"), SignedJwt("d.e.f")))
    )
  }

  test("HistoricalKeysClaims: the example of section 8.7.2, with the whole keys") {
    val json =
      """|{
         |  "iss": "https://trust-anchor.federation.example.com",
         |  "iat": 1666335600,
         |  "keys": [
         |    {"kty": "RSA", "n": "5s4qi", "e": "AQAB", "kid": "2Hno", "iat": 1661151600, "exp": 1677052800},
         |    {
         |      "kty": "RSA", "n": "ng5jr", "e": "AQAB", "kid": "8Kno", "iat": 1647932400, "exp": 1663830000,
         |      "revoked": {"revoked_at": 1661151600, "reason": "compromised"}
         |    }
         |  ]
         |}""".stripMargin
    keepsEverything[HistoricalKeysClaims](json)
    val reasons = JsonDocument.read[HistoricalKeysClaims](json).map(_.keys.map(_.use.revoked.flatMap(_.reason)))
    assertEquals(reasons, Right(List(None, Some(KeyRevocationReason.Compromised))))
    refuses[HistoricalKeysClaims]("""{"iss": "https://a.example", "iat": 1, "keys": [{"kid": "a"}]}""", "exp")
    keepsEverything[SignedJwksClaims](
      """{"keys": [{"kty": "RSA", "kid": "a"}], "iss": "https://a.example", "sub": "https://a.example", "iat": 1, "exp": 2}"""
    )
  }
}
