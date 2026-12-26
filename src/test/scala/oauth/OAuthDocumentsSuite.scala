package oauth

import java.time.Instant
import testkit.{RegisteredMembers, TypeSuite}
import oauth.jose.*
import oauth.dpop.*
import oauth.device.*
import oauth.registration.*
import oauth.metadata.*
import scala.concurrent.{Await, Promise}
import scala.concurrent.duration.*
import scala.util.{Failure, Success}
import oauth.introspection.*
import oauth.par.*

class OAuthDocumentsSuite extends TypeSuite {

  test("every registered member is read and written again") {
    keepsEverything[AuthorizationServerMetadata](RegisteredMembers.AuthorizationServer)
    keepsEverything[ProtectedResourceMetadata](RegisteredMembers.ProtectedResource)
    keepsEverything[ClientMetadata](RegisteredMembers.Client)
    keepsEverything[ClientRegistrationResponse](RegisteredMembers.ClientRegistration)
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
    val bad = JsonDocument.read[TokenResponse]("""{"access_token":"s3cr3t\n","token_type":"bearer"}""")
    assert(bad.isLeft && !bad.toString.contains("s3cr3t"), bad)
    val good =
      JsonDocument.read[TokenResponse](
        """{"access_token":"s3cr3t","token_type":"bearer","refresh_token":"s3cr3t","pct":"s3cr3t"}"""
      )
    assert(good.isRight && !good.toString.contains("s3cr3t"), good)
    assert(!munitPrint(good).contains("s3cr3t"))
  }

  test("ErrorResponse") {
    keepsEverything[ErrorResponse]("""{"error":"invalid_grant","error_description":"It has expired."}""")
    keepsEverything[ErrorResponse]("""{"error":"x_custom","error_uri":"https://as.example/errors#x"}""")
    refuses[ErrorResponse]("""{"error_description":"x"}""", "error")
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

  test("IntrospectionResponse") {
    assertEquals(JsonDocument.write(IntrospectionResponse.Inactive), """{"active":false}""")
    keepsEverything[IntrospectionResponse](
      """{"active":true,"scope":"a b","client_id":"c","username":"u","token_type":"DPoP","exp":1,"iat":2,"nbf":3,
        |"sub":"s","aud":["a","b"],"iss":"https://as.example","jti":"j",
        |"cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
        |"x5t#S256":"bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2","jwk":{"kty":"EC"},"kid":"k"},
        |"act":{"sub":"x","iss":"i","client_id":"c","act":{"sub":"y"}},"may_act":{"sub":"z"},
        |"authorization_details":[{"type":"payment"}],"acr":"0","auth_time":4,"vot":"P1.Cc.Ac",
        |"vtm":"https://x.example/vot","ace_profile":"coap_dtls","cnonce":"AAAA","cti":"AAAA","exi":5,
        |"permissions":[{"resource_id":"1","resource_scopes":["view"]}]}""".stripMargin
    )
  }

  test("IntrospectionTokenClaims, based on the example of RFC 9701") {
    keepsEverything[IntrospectionTokenClaims](
      """{"iss":"https://as.example.com/","aud":"https://rs.example.com/resource","iat":1514797892,
        |"token_introspection":{"active":true,"scope":"dolphin read write","client_id":"paiB2goo0a","exp":1514797942,
        |"iat":1514797822,"sub":"Z5O3upPC88QrAjx00dis","aud":"https://rs.example.com/resource",
        |"iss":"https://as.example.com/","jti":"t1FoCCaZd4Xv4ORJUWVUeTZfsKhW30CQCrWDDjwXy6w"}}""".stripMargin
    )
    refuses[IntrospectionTokenClaims](
      """{"iss":"https://as.example.com/","aud":"https://rs.example.com/resource","iat":1}""",
      "token_introspection"
    )
  }

  test("an audience is one text or a list, and not empty") {
    def aud(json: String) = JsonDocument.read[Audience](json)
    assertEquals(aud("\"a\""), Right(Audience(AudienceMember("a"))))
    assertEquals(aud("[\"a\"]"), aud("\"a\""))
    assertEquals(aud(" [\"b\",\"a\"]").map(JsonDocument.write), Right("""["a","b"]"""))
    assertEquals(aud("[\"a\"]").map(JsonDocument.write), Right("\"a\""))
    List("[]", "\"\"", "[\"a\",\"\"]", "1", "null", "{}").foreach(json => assert(aud(json).isLeft, json))
  }

  test("times are seconds since 1970, with or without a fraction") {
    import JsonCodecs.given
    def time(json: String) = JsonDocument.read[Instant](json)
    assertEquals(time("1700000000"), Right(Instant.ofEpochSecond(1700000000)))
    assertEquals(time("1.5"), Right(Instant.ofEpochMilli(1500)))
    assertEquals(time("-1.5"), Right(Instant.ofEpochMilli(-1500)))
    assertEquals(JsonDocument.write(Instant.ofEpochMilli(1500)), "1")
    List("1e300", "\"1\"", "null", "-1e18").foreach(json => assert(time(json).isLeft, json))
  }

  test("claims of access tokens, assertions and DPoP proofs") {
    keepsEverything[AccessTokenClaims](
      """{"iss":"https://as.example","exp":2,"aud":"https://api.example","sub":"s","client_id":"c","iat":1,"jti":"j",
        |"scope":"a","auth_time":1,"acr":"0","amr":["pwd","otp"]}""".stripMargin
    )
    // An item of the last three is a text or an object
    val withRoles =
      """{"iss":"https://as.example","exp":2,"aud":"https://api.example","sub":"s","client_id":"c","iat":1,"jti":"j",
        |"groups":[{"value":"e9e30dba","display":"Tour Guides"}],"roles":["Student"],"entitlements":[]}""".stripMargin
    keepsEverything[AccessTokenClaims](withRoles)
    assertEquals(
      JsonDocument.read[AccessTokenClaims](withRoles).map(_.roles),
      Right(Some(List(JsonValue("Student"))))
    )
    refuses[AccessTokenClaims]("""{"iss":"http://as.example"}""", "Should be an https URL")
    keepsEverything[AssertionClaims](
      """{"iss":"c","sub":"c","aud":"https://as.example","exp":2,"nbf":1,"iat":1,"jti":"j"}"""
    )
    keepsEverything[DpopProofClaims](
      """{"jti":"-BwC3ESc6acc2lTc","htm":"POST","htu":"https://server.example.com/token","iat":1562262616,
        |"ath":"fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo","nonce":"n"}""".stripMargin
    )
    refuses[DpopProofClaims]("""{"jti":"j","htm":"GET","htu":"https://x.example/?a=b","iat":1}""", "no query")
  }

  test("a missing list is not an empty one") {
    val none  = JsonDocument.read[ProtectedResourceMetadata]("""{"resource":"https://api.example"}""")
    val empty = JsonDocument.read[ProtectedResourceMetadata](
      """{"resource":"https://api.example","bearer_methods_supported":[]}"""
    )
    assertEquals(none.map(_.bearerMethodsSupported), Right(None))
    assertEquals(empty.map(_.bearerMethodsSupported), Right(Some(Nil)))
    assert(empty.map(JsonDocument.write).exists(_.contains("bearer_methods_supported")))
    refuses[AuthorizationServerMetadata]("""{"issuer":"https://as.example"}""", "response_types_supported")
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

  test("JsonObject keeps an object, and only an object") {
    assertEquals(JsonObject.either(""" {"a": [1, {"b":null}]} """).map(_.json), Right("""{"a": [1, {"b":null}]}"""))
    List("[]", "1", "\"a\"", "null", "", "{\"a\"").foreach(json => assert(JsonObject.either(json).isLeft, json))
  }

  private def nestedActors(count: Int): String = "{\"act\":" * (count - 1) + "{}" + "}" * (count - 1)

  test("a chain of actors is read up to its limit, and a longer one is refused") {
    keepsEverything[Actor](nestedActors(Actor.MaxActors))
    refuses[Actor](nestedActors(Actor.MaxActors + 1), "at most 100 actors")
  }

  test("a longer chain of actors can still be written") {
    val chain = (1 to 250).foldLeft(Actor())((actor, _) => Actor(act = Some(actor)))
    assertEquals(JsonDocument.write(chain), nestedActors(251))
  }

  test("deeply nested JSON does not overflow a small stack") {
    val depth = 1000000
    onSmallStack {
      refuses[Actor](nestedActors(depth), "at most 100 actors")
      refuses[AccessTokenClaims](s"""{"act":${nestedActors(depth)}}""", "at most 100 actors")
      // Members that no class knows are skipped, and a JsonObject is kept as text: neither depends on the depth.
      assertEquals(JsonDocument.read[Actor](s"""{"other":${"[" * depth}${"]" * depth}}"""), Right(Actor()))
      assert(JsonDocument.read[JsonObject](nestedActors(depth)).isRight)
    }
  }

  /** The default size of a stack depends on the system: 2 MB on a Mac with an ARM chip, 1 MB on Linux x64. */
  private def onSmallStack(test: => Unit): Unit = {
    val outcome = Promise[Unit]()
    // Try does not catch a StackOverflowError
    def run(): Unit =
      outcome.complete {
        try Success(test)
        catch { case error: Throwable => Failure(error) }
      }: Unit
    Thread(null, () => run(), "small-stack", 256 * 1024).start()
    Await.result(outcome.future, 30.seconds)
  }

  test("the common members of an authorization detail, with the example of RFC 9396") {
    val json =
      """{"type":"customer_information","locations":["https://example.com/customers"],"actions":["read","write"],
        |"datatypes":["contacts","photos"]}""".stripMargin.replace("\n", "")
    val fields = AuthorizationDetailFields(
      locations = Some(List("https://example.com/customers")),
      actions = Some(List("read", "write")),
      datatypes = Some(List("contacts", "photos"))
    )
    val built = AuthorizationDetail(AuthorizationDetailType("customer_information"), fields)
    assertEquals(JsonDocument.write(built), json)
    assertEquals(JsonDocument.read[AuthorizationDetail](json), Right(built))
    assertEquals(built.fields, Right(fields))
  }

  test("an authorization detail can use the names of the common members in its own way") {
    val own = JsonDocument.read[AuthorizationDetail]("""{"type":"t","actions":"read","amount":1}""")
    assert(own.exists(_.fields.isLeft), own)
    assertEquals(own.map(JsonDocument.write), Right("""{"type":"t","actions":"read","amount":1}"""))
    val none = JsonDocument.read[AuthorizationDetail]("""{"type":"t","amount":1}""")
    assertEquals(none.flatMap(_.fields), Right(AuthorizationDetailFields()))
  }

  test("response_modes of a client (FAPI 2.0 Message Signing section 5.3.3)") {
    keepsEverything[ClientMetadata]("""{"response_modes":["jwt","form_post.jwt"]}""")
  }

  test("JsonValue keeps any JSON value, and nothing else") {
    assertEquals(JsonValue("a\"b").json, "\"a\\\"b\"")
    assertEquals(JsonValue(-1L).json, "-1")
    assertEquals(JsonValue(true).json, "true")
    List("\"a\"", "1.0", "false", "null", "[1,{}]", "{\"a\":1}")
      .foreach(json => assertEquals(JsonValue.either(s" $json ").map(_.json), Right(json)))
    List("", "a", "[1", "1 2").foreach(json => assert(JsonValue.either(json).isLeft, json))
  }
}
