package oauth

import testkit.{RegisteredValues, TypeSuite}
import oauth.jose.*
import oauth.dpop.*
import oauth.device.*
import oauth.registration.*
import oauth.jar.*
import oauth.par.*
import oauth.uma.*

/** The values of the extensions of OAuth 2.0. */
class OAuthValuesSuite extends TypeSuite {

  rule("Issuer", Issuer.either)("https://as.example", "https://as.example:8443/tenant", "https://[::1]/")(
    "",
    "http://as.example",
    "https://",
    "https:///x",
    "https://as.example?a=b",
    "https://as.example#f",
    "as.example",
    "https://as.example/a b"
  )
  rule("HttpsUrl", HttpsUrl.either)("https://as.example/jwks?v=1")(
    "http://as.example/jwks",
    "https://as.example/#f",
    "https:///jwks",
    "https://?a"
  )
  rule("WebUrl", WebUrl.either)("http://x.example/a#b", "https://x.example")(
    "javascript:alert(1)",
    "https://#a",
    "/a",
    ""
  )
  rule("HttpTargetUri", HttpTargetUri.either)("https://api.example/v1", "http://localhost:8080/")(
    "https://api.example/v1?a=b",
    "https://api.example/v1#f",
    "/v1"
  )
  rule("RequestUri", RequestUri.either)("https://client.example/r#hash", "urn:ietf:params:oauth:request_uri:abc")(
    "",
    "/r",
    "https://#a",
    "a b:c"
  )

  rule("StringOrURI", TokenIssuer.either, Subject.either, AudienceMember.either)(
    "client-1",
    "https://as.example/a?b#c",
    "urn:example:a",
    "caf\u00e9"
  )("", "a b:c", ":a", "1a:b", "https://x.example/ ")

  rule("GrantType and TokenType", GrantType.either, TokenType.either)("password", "urn:x:y")("", "a b", "a\"b")
  rule("ResponseType", ResponseType.either)("code", "code id_token", "none")(
    "",
    " ",
    "code ",
    " code",
    "code  token",
    "a-b"
  )
  rule("Scope", Scope.either)("a", "a b", "tickets:read tickets:write")("", " ", "a ", " a", "a  b", "a\tb", "a \"b\"")
  rule("hashes", JwkThumbprint.either, CertificateThumbprint.either, AccessTokenHash.either)(
    "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" // RFC 9449 section 6.1
  )("", "a" * 42, "a" * 44, "a" * 42 + "=")
  rule("signed JWTs", SignedJwt.either, DpopProof.either)("a.b.c")("", "a.b", "a.b.", "a.b.c.d.e")
  rule("JWTs", ClientAssertion.either, JwtAssertion.either, RequestObject.either)("a.b.c", "a..c.d.e")(
    "a.b.",
    "a.b.c.d",
    "a b.c.d"
  )
  rule("EncryptedJwk", EncryptedJwk.either)("a.b.c.d.e", "a..c.d.e")("", "a.b.c", "a.b.c.d", "a.b.c.d.", "a.b.c.d.e.f")
  rule("DpopNonce", DpopNonce.either)("eyJ7S_zG.eyJH0-Z.HX4w-7v")("", "a b", "a\"b")
  rule("HttpMethod", HttpMethod.either)("GET", "M-SEARCH")("", "GET ", "a/b")
  rule("LanguageTag", LanguageTag.either)("en", "fr-CA", "zh-Hant-TW", "de-DE-1996")(
    "",
    "en_US",
    "en-",
    "-en",
    "123456789"
  )
  rule("URIs that name a kind", TokenTypeId.either, ClientAssertionType.either)("urn:ietf:params:oauth:token-type:jwt")(
    "",
    "jwt"
  )
  rule("Seconds", text => text.toLongOption.toRight("").flatMap(Seconds.either))("0", "3600")("-1")
  rule("PositiveSeconds", text => text.toLongOption.toRight("").flatMap(PositiveSeconds.either))("1", "3600")("0", "-1")

  test("the order of scopes and response types does not matter") {
    assertEquals(Scope.either("b a"), Scope.either("a b"))
    assertEquals(Scope.either("b a").map(_.render), Right("a b"))
    assertEquals(ResponseType.either("id_token code"), ResponseType.either("code id_token"))
    assertEquals(
      ResponseType(ResponseName.Token, ResponseName.IdToken, ResponseName.Code).render,
      "code id_token token"
    )
    assertEquals(Scope.fromSet(Set.empty), None)
  }

  test("token types are compared without upper and lower case") {
    assert(TokenType("bearer").sameAs(TokenType.Bearer))
    assert(!TokenType.DPoP.sameAs(TokenType.Bearer))
  }

  rule("ParameterName", ParameterName.either)("client_id", "pre-authorized_code", "a.1")("", "a b", "a=b", "é")
  rule("AceProfile and VectorOfTrust", AceProfile.either, VectorOfTrust.either)("P1.Cc.Ac")("")
  rule("ClientRegistrationType and RequestUriMethod", ClientRegistrationType.either, RequestUriMethod.either)("post")(
    "",
    "a b"
  )

  test("a token status is not negative") {
    assertEquals(TokenStatus.either(2), Right(TokenStatus.Suspended))
    assert(TokenStatus.either(-1).isLeft)
  }

  test("a persisted claims token does not print its value")(hidesItsValue(PersistedClaimsToken.either("s3cr3t")))

  test("JWT types are compared as media types") {
    assert(JwtType("application/at+jwt").sameAs(JwtType.AccessToken))
    assert(JwtType.AccessToken.sameAs(JwtType("application/at+jwt")))
    assert(JwtType("DPoP+JWT").sameAs(JwtType.DpopProof))
    assert(!JwtType.DpopProof.sameAs(JwtType.AccessToken))
    assert(!JwtType("JWT").sameAs(JwtType.AccessToken))
    assert(!JwtType("text/at+jwt").sameAs(JwtType.AccessToken))
    assert(JwtType.either("").isLeft)
  }

  test("credentials do not print their value") {
    hidesItsValue(
      ClientAssertion.either("s3cr3t.a.b"),
      JwtAssertion.either("s3cr3t.a.b"),
      DpopProof.either("s3cr3t.a.b"),
      SecurityToken.either("s3cr3t"),
      DeviceCode.either("s3cr3t"),
      UserCode.either("s3cr3t"),
      VerificationUriComplete.either("https://x.example?s3cr3t"),
      RegistrationAccessToken.either("s3cr3t"),
      RequestUri.either("urn:s3cr3t")
    )
  }

  test("long URLs and tokens do not overflow the stack") {
    val long = "a%20" * 1_000_000
    assert(HttpsUrl.either("https://x.example/" + long).isRight)
    assert(Issuer.either("https://x.example/" + long).isRight)
    assert(WebUrl.either("https://x.example/" + long).isRight)
    assert(Subject.either("urn:" + long).isRight)
    assert(ClientAssertion.either(s"a.${"b" * 4_000_000}.c").isLeft)
  }

  /** The longest value that is accepted, and one character more. `text` makes a valid value of a length. */
  private def longest(name: String, max: Int, checks: Check*)(text: Int => String): Unit =
    test(s"$name: at most $max characters") {
      checks.foreach { check =>
        assert(check(text(max)).isRight)
        assert(check(text(max + 1)).left.exists(_.contains(s"maximum length of $max")))
      }
    }

  longest("names", 255, ClientId.either, Username.either, JwtId.either)("a" * _)
  longest("RequestUri", 512, RequestUri.either)(length => "urn:" + "a" * (length - 4))
  longest("RequestUriReference", 478, RequestUriReference.either)("a" * _)

  test("the longest reference still makes a valid request_uri") {
    val uri = RequestUriReference.either("a" * 478).map(_.requestUri.value: String)
    assertEquals(uri.map(_.length), Right(512))
    assert(uri.flatMap(RequestUri.either).isRight)
  }

  longest("URIs", 4000, RedirectUri.either, ResourceUri.either)(length => "urn:" + "a" * (length - 4))
  longest(
    "secrets",
    4000,
    State.either,
    ClientSecret.either,
    Password.either,
    AuthorizationCode.either,
    DeviceCode.either,
    UserCode.either
  )("a" * _)
  longest("DpopProof", 4000, DpopProof.either)(length => "a.b." + "c" * (length - 4))
  longest("tokens", 51200, AccessToken.either, RefreshToken.either, SecurityToken.either)("a" * _)
  longest("JWTs", 51200, ClientAssertion.either, JwtAssertion.either, RequestObject.either)(length =>
    "a.b." + "c" * (length - 4)
  )

  test("a response type knows its default mode and grant types") {
    import ResponseType.*
    val codeOnly  = Set(GrantType.AuthorizationCode)
    val implicits = Set(GrantType.Implicit)
    // OpenID Connect Dynamic Client Registration section 2 has this table, except for the last three rows
    val expected = List(
      (Code, ResponseMode.Query, codeOnly),
      (IdToken, ResponseMode.Fragment, implicits),
      (IdTokenToken, ResponseMode.Fragment, implicits),
      (CodeIdToken, ResponseMode.Fragment, codeOnly ++ implicits),
      (CodeToken, ResponseMode.Fragment, codeOnly ++ implicits),
      (CodeIdTokenToken, ResponseMode.Fragment, codeOnly ++ implicits),
      (Token, ResponseMode.Fragment, implicits),
      (NoResponse, ResponseMode.Query, Set.empty[GrantType]),
      (VpToken, ResponseMode.Fragment, Set.empty[GrantType])
    )
    expected.foreach { (responseType, mode, grantTypes) =>
      assertEquals(responseType.defaultMode, Some(mode), responseType.render)
      assertEquals(responseType.requiredGrantTypes, grantTypes, responseType.render)
    }
    assertEquals(ResponseType(ResponseName.Code, ResponseName("x_other")).defaultMode, None)
    assert(CodeIdToken.contains(ResponseName.Code) && !CodeIdToken.contains(ResponseName.Token))
  }

  test("a scope includes another one") {
    val scope = Scope(ScopeToken("a"), ScopeToken("b"))
    assert(scope.contains(ScopeToken("a")) && !scope.contains(ScopeToken("A")))
    assert(scope.includes(Scope(ScopeToken("b"))) && scope.includes(scope))
    assert(!scope.includes(Scope(ScopeToken("b"), ScopeToken("c"))))
  }

  test("what each response mode and client authentication method uses") {
    import ClientAuthenticationMethod.*
    import ResponseMode.*
    List(Jwt, QueryJwt, FragmentJwt, FormPostJwt, DirectPostJwt, DcApiJwt).foreach(mode => assert(mode.usesJwt, mode))
    List(Query, Fragment, FormPost, DirectPost, DcApi, ResponseMode("x.jwt")).foreach(mode =>
      assert(!mode.usesJwt, mode)
    )

    val all = List(Public, ClientSecretBasic, ClientSecretPost, ClientSecretJwt, PrivateKeyJwt, TlsClientAuth) ++
      List(SelfSignedTlsClientAuth, ClientAuthenticationMethod("x_other"))
    assertEquals(all.filter(_.usesClientSecret), List(ClientSecretBasic, ClientSecretPost, ClientSecretJwt))
    assertEquals(all.filter(_.usesAssertion), List(ClientSecretJwt, PrivateKeyJwt))
    assertEquals(all.filter(_.usesCertificate), List(TlsClientAuth, SelfSignedTlsClientAuth))
  }

  test("FAPI 2.0 allows PS256, ES256 and EdDSA, also under its newer name") {
    import JwsAlgorithm.*
    val signing = RegisteredValues.SigningAlgorithms.flatMap(JwsAlgorithm.either(_).toOption)
    assertEquals(signing.filter(_.isAllowedByFapi2), Set(PS256, ES256, EdDSA, Ed25519))
    assert(!JwsAlgorithm("x").isAllowedByFapi2)
  }

  test("every registered algorithm uses a shared secret or a public key, and not both") {
    val signing = RegisteredValues.SigningAlgorithms.flatMap(JwsAlgorithm.either(_).toOption)
    assertEquals(signing.filter(a => a.usesSharedSecret == a.usesPublicKey), Set(JwsAlgorithm.NoSignature))
    assertEquals(signing.filter(_.usesSharedSecret), Set(JwsAlgorithm.HS256, JwsAlgorithm.HS384, JwsAlgorithm.HS512))
    assert(!JwsAlgorithm.NoSignature.usesPublicKey && !JwsAlgorithm("x").usesPublicKey)

    val encryption = RegisteredValues.KeyEncryptionAlgorithms.flatMap(JweAlgorithm.either(_).toOption)
    assertEquals(encryption.filter(a => a.usesSharedSecret == a.usesPublicKey), Set.empty[JweAlgorithm])
    val asymmetric = encryption.filter(_.usesPublicKey).map(a => a: String)
    assert(asymmetric.forall(name => List("RSA", "ECDH", "HPKE").exists(name.startsWith)), asymmetric)
  }
}
