package oauth

import oauth.metadata.AuthorizationServerMetadata
import oauth.registration.*
import testkit.TypeSuite

class ClientIdMetadataSuite extends TypeSuite {
  rule("ClientIdUrl", ClientIdUrl.either)(
    "https://example.com/client",
    "https://example.com:8443/a/b.json",
    "https://example.com/client?v=1",
    "https://example.com/client?next=/../",
    "https://example.com/a..b/...",
    "https://example.com/client/"
  )(
    "",
    "http://example.com/client",
    "https://example.com",
    "https://example.com/",
    "https://example.com?a=/b",
    "https://user@example.com/client",
    "https://user:password@example.com/client",
    "https://example.com/client#a",
    "https://example.com/./client",
    "https://example.com/a/../client",
    "https://example.com/a/..",
    "https://example.com/a/%2e%2E/client",
    "https://example.com/a/%2e",
    "https:///client",
    "https://example.com/" + "a" * 2048
  )
  rule("SpiffeId", SpiffeId.either)(
    "spiffe://example.org",
    "spiffe://example.org/my-oauth-client",
    "spiffe://10.0.0.1/ns/a_b/sa/C.d"
  )(
    "",
    "spiffe://",
    "spiffe:///a",
    "https://example.org/a",
    "spiffe://Example.org/a",
    "spiffe://example.org:80/a",
    "spiffe://a@example.org/a",
    "spiffe://example.org/",
    "spiffe://example.org/a/",
    "spiffe://example.org/a//b",
    "spiffe://example.org/../a",
    "spiffe://example.org/a/.",
    "spiffe://example.org/a%20b",
    "spiffe://example.org/*",
    "spiffe://example.org/a?b",
    s"spiffe://${"a" * 256}/a",
    "spiffe://example.org/" + "a" * 2048
  )
  rule("SpiffeIdPattern", SpiffeIdPattern.either)(
    "spiffe://example.org/client",
    "spiffe://example.org/workloads/*",
    "spiffe://example.org/*"
  )("spiffe://example.org/a*", "spiffe://example.org/*/a", "spiffe://example.org/**", "*")

  test("SpiffeIdPattern: allows the same id, and whole path segments after a prefix (section 5.1)") {
    val prefix = SpiffeIdPattern("spiffe://example.org/client/*")
    assert(prefix.allows(SpiffeId("spiffe://example.org/client/123")))
    assert(prefix.allows(SpiffeId("spiffe://example.org/client/123/4")))
    assert(!prefix.allows(SpiffeId("spiffe://example.org/client123")))
    assert(!prefix.allows(SpiffeId("spiffe://example.org/client")))
    assert(!prefix.allows(SpiffeId("spiffe://example.org.evil/client/123")))
    val exact = SpiffeIdPattern("spiffe://example.org/client")
    assert(exact.allows(SpiffeId("spiffe://example.org/client")))
    assert(!exact.allows(SpiffeId("spiffe://example.org/client/123")))
  }

  test("the SPIFFE methods: an assertion, a certificate, and no client secret") {
    import ClientAuthenticationMethod.*
    assert(SpiffeJwt.usesAssertion && !SpiffeJwt.usesCertificate)
    assert(SpiffeX509.usesCertificate && !SpiffeX509.usesAssertion)
    assert(!List(SpiffeJwt, SpiffeX509, SpiffeWit).exists(_.usesClientSecret))
  }

  test("ClientIdUrl: is also a client id, unless it is too long for one") {
    assertEquals(
      ClientIdUrl("https://example.com/client").clientId,
      Some(ClientId("https://example.com/client"))
    )
    assertEquals(
      ClientIdUrl.either("https://example.com/" + "a" * 300).map(_.clientId),
      Right(None)
    )
  }

  private val url = """"client_id": "https://app.example/client.json""""

  test("ClientIdMetadataDocument: keeps the metadata of a client") {
    keepsEverything[ClientIdMetadataDocument](
      s"""|{
          |  $url,
          |  "client_name": "Example",
          |  "redirect_uris": ["https://app.example/callback"],
          |  "token_endpoint_auth_method": "spiffe_jwt",
          |  "jwks_uri": "https://app.example/jwks.json",
          |  "spiffe_id": "spiffe://example.org/workloads/*",
          |  "spiffe_bundle_endpoint": "https://example.org/bundle.json"
          |}""".stripMargin
    )
    keepsEverything[AuthorizationServerMetadata](
      """|{"issuer": "https://as.example", "response_types_supported": ["code"],
         | "client_id_metadata_document_supported": true}""".stripMargin
    )
  }

  test("ClientIdMetadataDocument: refuses what section 4.1 forbids") {
    refuses[ClientIdMetadataDocument]("""{"client_name": "Example"}""", "client_id")
    refuses[ClientIdMetadataDocument]("""{"client_id": "s6BhdRkqt3"}""", "https URL")
    refuses[ClientIdMetadataDocument](s"""{$url, "client_secret": "abc"}""", "client secret")
    refuses[ClientIdMetadataDocument](s"""{$url, "client_secret_expires_at": 0}""", "client secret")
    for (method <- List("client_secret_basic", "client_secret_post", "client_secret_jwt"))
      refuses[ClientIdMetadataDocument](s"""{$url, "token_endpoint_auth_method": "$method"}""", "client secret")
    refuses[ClientIdMetadataDocument](
      s"""{$url, "jwks": {"keys": []}, "jwks_uri": "https://app.example/jwks.json"}""",
      "both jwks and jwks_uri"
    )
  }
}
