package oauth

import oauth.challenge.*
import oauth.jose.JwsAlgorithm
import oauth.uma.PermissionTicket
import testkit.TypeSuite

class ChallengeSuite extends TypeSuite {
  private val read = WwwAuthenticate.read

  /** Reads one challenge and writes it again. */
  private def keeps(header: String)(challenge: Challenge)(using munit.Location): Unit = {
    assertEquals(read(header), Right(List(challenge)))
    assertEquals(WwwAuthenticate.write(challenge).flatMap(read), Right(List(challenge)))
  }

  private def refuses(header: String, message: String)(using munit.Location): Unit = {
    val parseResult = read(header)
    assert(parseResult.left.exists(_.contains(message)), parseResult)
  }

  private val es256AndPS256 = NonEmptyList.either(List(JwsAlgorithm.ES256, JwsAlgorithm.PS256)).toOption

  private def described(error: ErrorCode, description: ErrorDescription): TokenChallenge =
    TokenChallenge(error = Some(error), errorDescription = Some(description))

  rule("AuthScheme", AuthScheme.either)("Bearer", "x-custom")("", "a b", "a,b", "a=b", "a\n")
  rule("Realm", Realm.either)("example", "a \"b\" \\ c")("", "a\nb", "a\r", "\u00e9")

  test("Bearer: the examples of RFC 6750 section 3") {
    keeps("""Bearer realm="example"""")(Challenge.Bearer(TokenChallenge(realm = Some(Realm("example")))))
    keeps(
      """Bearer realm="example",
        |                  error="invalid_token",
        |                  error_description="The access token expired"""".stripMargin.replace("\n", "")
    )(
      Challenge.Bearer(
        described(ErrorCode.InvalidToken, ErrorDescription("The access token expired"))
          .copy(realm = Some(Realm("example")))
      )
    )
    keeps("""Bearer scope="urn:example:channel=HBO&urn:example:rating=G,PG-13"""")(
      Challenge.Bearer(
        TokenChallenge(scope = Some(Scope(ScopeToken("urn:example:channel=HBO&urn:example:rating=G,PG-13"))))
      )
    )
  }

  test("DPoP: the examples of RFC 9449 sections 7.1 and 9") {
    keeps("""DPoP algs="ES256 PS256"""")(Challenge.Dpop(algs = es256AndPS256))
    keeps("""DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"""")(
      Challenge.Dpop(
        described(ErrorCode.UseDpopNonce, ErrorDescription("Resource server requires nonce in DPoP proof"))
      )
    )
  }

  test("several challenges in one header: the examples of RFC 9449 section 7.2") {
    assertEquals(
      read("""Bearer, DPoP algs="ES256 PS256""""),
      Right(List(Challenge.Bearer(), Challenge.Dpop(algs = es256AndPS256)))
    )
    assertEquals(
      read("""Bearer error="invalid_token", error_description="Invalid token", DPoP algs="ES256 PS256""""),
      Right(
        List(
          Challenge.Bearer(described(ErrorCode.InvalidToken, ErrorDescription("Invalid token"))),
          Challenge.Dpop(algs = es256AndPS256)
        )
      )
    )
    val both = described(ErrorCode.InvalidRequest, ErrorDescription("Multiple methods used to include access token"))
    assertEquals(
      read(
        """Bearer error="invalid_request", error_description="Multiple methods used to include access token",
          | DPoP algs="ES256 PS256", error="invalid_request",
          | error_description="Multiple methods used to include access token"""".stripMargin.replace("\n", "")
      ),
      Right(List(Challenge.Bearer(both), Challenge.Dpop(both, es256AndPS256)))
    )
  }

  test("how the user signed in, and the metadata of the API: the examples of RFC 9470 and RFC 9728") {
    val needed = described(
      ErrorCode.InsufficientUserAuthentication,
      ErrorDescription("More recent authentication is required")
    )
    val challengePrefix = """Bearer error="insufficient_user_authentication",
                  | error_description="More recent authentication is required"""".stripMargin.replace("\n", "")
    keeps(s"""$challengePrefix, max_age="5"""")(Challenge.Bearer(needed.copy(maxAge = Some(Seconds(5)))))
    keeps(s"""$challengePrefix, max_age=5""")(Challenge.Bearer(needed.copy(maxAge = Some(Seconds(5)))))
    // The order says which one is preferred
    keeps(s"""$challengePrefix, acr_values="phrh myACR"""")(
      Challenge.Bearer(needed.copy(acrValues = NonEmptyList.either(List(Acr("phrh"), Acr("myACR"))).toOption))
    )
    keeps("""Bearer resource_metadata="https://resource.example.com/.well-known/oauth-protected-resource"""")(
      Challenge.Bearer(
        TokenChallenge(resourceMetadata =
          Some(HttpsUrl("https://resource.example.com/.well-known/oauth-protected-resource"))
        )
      )
    )
  }

  test("UMA: the example of the Grant section 3.2.1") {
    val header   = """UMA realm="example", as_uri="https://as.example.com", ticket="016f84e8-f9b9-11e0-bd6f""""
    val expected = PermissionTicket
      .either("016f84e8-f9b9-11e0-bd6f")
      .map(ticket => List(Challenge.Uma(Issuer("https://as.example.com"), ticket, Some(Realm("example")))))
    assertEquals(read(header), expected)
    assert(!read(header).toString.contains("016f84e8"))
    refuses("""UMA as_uri="https://as.example.com"""", "ticket: Is missing")
    refuses("""UMA ticket="a"""", "as_uri: Is missing")
  }

  test("other schemes: the example of RFC 9110 section 11.6.1, and one without parameters") {
    assertEquals(
      read("""Basic realm="simple", Newauth realm="apps", type=1, title="Login to \"apps\"""""),
      Right(
        List(
          Challenge.Other(AuthScheme("Basic"), Map("realm" -> "simple")),
          Challenge.Other(AuthScheme("Newauth"), Map("realm" -> "apps", "type" -> "1", "title" -> "Login to \"apps\""))
        )
      )
    )
    keeps("Negotiate oYG/+w==")(Challenge.Other(AuthScheme("Negotiate"), token68 = Some("oYG/+w==")))
    keeps("Negotiate")(Challenge.Other(AuthScheme("Negotiate")))
    assertEquals(
      read("Negotiate oYG=, Bearer"),
      Right(List(Challenge.Other(AuthScheme("Negotiate"), token68 = Some("oYG=")), Challenge.Bearer()))
    )
  }

  test("what the grammar allows: upper and lower case, white space, and empty items") {
    val expected = Right(List(Challenge.Bearer(TokenChallenge(error = Some(ErrorCode.InvalidToken)))))
    List(
      "bearer ERROR=invalid_token",
      "Bearer   error =\t\"invalid_token\" ",
      ", ,Bearer , error=\"invalid_token\",,",
      "Bearer error=\"invalid\\_token\"",
      "Bearer error=invalid_token, unknown=\"a, DPoP b=c\""
    ).foreach(header => assertEquals(read(header), expected, header))
  }

  test("what the grammar does not allow") {
    refuses("", "Should have a challenge")
    refuses(" , ", "Should have a challenge")
    refuses("error=\"a\"", "Should start with a scheme")
    refuses("Bearer error=\"a", "error: Should end with a quote")
    refuses("Bearer error=\"a\\", "error: Should end with a quote")
    refuses("Bearer error=", "Bearer: Should have parameters")
    refuses("Bearer error=, realm=a", "Bearer: Should have parameters") // `error=` alone could be a token68
    refuses("Bearer realm=a, error=, scope=b", "error: Should be a token or a quoted string")
    refuses("Bearer error=\"a\" realm=\"b\"", "error: Should be followed by a comma")
    refuses("Bearer DPoP algs=ES256", "name=value")
    refuses("Bearer error=\"a\nb\"", "error: Should not have control characters")
    refuses("Bearer/1", "Bearer: Should be followed by a space")
    refuses("\"Bearer\"", "Should have the name of a scheme")
    refuses("Negotiate oYG=, realm=\"apps\"", "Negotiate: Should have parameters or a token68, and not both")
  }

  test("a parameter that is there twice or has a wrong value is refused, without repeating the value") {
    refuses("Bearer error=a, Error=b", "error: Should not be there more than once")
    refuses("Basic realm=a, realm=b", "realm: Should not be there more than once")
    refuses("Bearer max_age=\"-1\"", "max_age: ")
    refuses("Bearer scope=\"a  b\"", "scope: ")
    refuses("Bearer resource_metadata=\"http://secr3t.example/\"", "resource_metadata: ")
    assert(!read("Bearer resource_metadata=\"http://secr3t.example/\"").toString.contains("secr3t"))
    // The same parameter in two challenges is fine
    assert(read("Bearer error=a, DPoP error=a").isRight)
  }

  test("writing escapes quotes and backslashes, and refuses what could add a header") {
    val realm = Challenge.Bearer(TokenChallenge(realm = Some(Realm("a \"b\" \\"))))
    assertEquals(WwwAuthenticate.write(realm), Right("""Bearer realm="a \"b\" \\""""))
    assertEquals(WwwAuthenticate.write(realm).flatMap(read), Right(List(realm)))

    val scheme = AuthScheme("X")
    val acr    = Acr.either("a\u0000").toOption.flatMap(value => NonEmptyList.either(List(value)).toOption)
    assert(acr.isDefined)
    List(
      Challenge.Bearer(TokenChallenge(acrValues = acr))                          -> "acr_values: Should be printable",
      Challenge.Other(scheme, Map("a" -> "b\r\nSet-Cookie: c=d"))                -> "a: Should be printable",
      Challenge.Other(scheme, Map("a\r\nb" -> "c"))                              -> "should be a token",
      Challenge.Other(scheme, Map("" -> "c"))                                    -> "should be a token",
      Challenge.Other(scheme, token68 = Some("a\r\nb"))                          -> "Should be letters",
      Challenge.Other(scheme, parameters = Map("a" -> "b"), token68 = Some("c")) -> "not both",
      Challenge.Other(
        scheme,
        parameters = Map("Realm" -> "a", "realm" -> "b")
      ) -> "realm: Should not be there more than once"
    ).foreach { (challenge, message) =>
      val written = WwwAuthenticate.write(challenge)
      assert(written.left.exists(_.contains(message)), written)
    }
  }

  test("a long header does not overflow the stack") {
    assert(read("Bearer realm=\"" + "a" * 1_000_000 + "\"").isRight)
    assert(read("Bearer" + "," * 1_000_000).isRight)
  }

  test("the status of each error") {
    def status(error: ErrorCode) = TokenChallenge(error = Some(error)).status
    assertEquals(TokenChallenge().status, Some(401))
    assertEquals(status(ErrorCode.InvalidRequest), Some(400))
    List(
      ErrorCode.InvalidToken,
      ErrorCode.InvalidDpopProof,
      ErrorCode.UseDpopNonce,
      ErrorCode.InsufficientUserAuthentication
    ).foreach(error => assertEquals(status(error), Some(401), error))
    assertEquals(status(ErrorCode.InsufficientScope), Some(403))
    assertEquals(status(ErrorCode("x_custom")), None)
  }

  test("the example of the README") {
    val refused =
      TokenChallenge(error = Some(ErrorCode.InsufficientScope), scope = Some(Scope(ScopeToken("tickets:read"))))
    assertEquals(
      WwwAuthenticate.write(Challenge.Bearer(refused)),
      Right("""Bearer scope="tickets:read", error="insufficient_scope"""")
    )
    assertEquals(refused.status, Some(403))
  }
}
