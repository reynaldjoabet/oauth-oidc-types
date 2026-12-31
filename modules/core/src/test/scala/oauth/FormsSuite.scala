package oauth

import oauth.introspection.IntrospectionRequest
import testkit.TypeSuite

/** Reading and writing forms, with the ones that an API sends. */
class FormsSuite extends TypeSuite {
  test("FormParameters: encoding as in RFC 6749 appendix B") {
    val text = FormParameters("a" -> " %&+\u00a3\u20ac")
    assertEquals(text.render, "a=+%25%26%2B%C2%A3%E2%82%AC")
    assertEquals(FormParameters.either(text.render), Right(text))
    assertEquals(FormParameters.either("a=1&&b&c=x=y").map(_.entries), Right(List("a" -> "1", "b" -> "", "c" -> "x=y")))
    assertEquals(FormParameters.either(""), Right(FormParameters()))
    assert(FormParameters.either("a=%").isLeft && FormParameters.either("a=%zz").isLeft)
  }

  test("FormParameters.and keeps order and skips only pairs already in the first form") {
    val first = FormParameters("a" -> "1")
    assertEquals(FormParameters().and(first), first)
    assertEquals(first.and(FormParameters()), first)
    assertEquals(first.and(first), first)
    assertEquals(first.and(FormParameters("a" -> "2")).render, "a=1&a=2")
    val more = FormParameters("b" -> "2", "a" -> "1", "b" -> "2", "a" -> "3")
    assertEquals(first.and(more).render, "a=1&b=2&b=2&a=3")
  }

  test("FormParameters: prints the names and not the values") {
    assertEquals(FormParameters("password" -> "hunter2", "x" -> "1").toString, "FormParameters(password, x)")
  }

  test("FormParameters: one parameter by itself, for the answer to a request that is refused") {
    val sent = FormParameters("state" -> "abc", "redirect_uri" -> "/cb", "scope" -> "a", "scope" -> "b", "nonce" -> "")
    assertEquals(sent.read[State](ParameterName.State), Right(Some(State("abc"))))
    assertEquals(sent.read[State](ParameterName.Nonce), Right(None))
    assert(sent.read[RedirectUri](ParameterName.RedirectUri).left.exists(_.startsWith("redirect_uri: ")))
    assertEquals(sent.read[Scope](ParameterName.Scope), Left("scope: Should not be sent more than once"))
  }

  test("FormDocument: empty and unknown parameters are skipped, and one sent twice is refused") {
    assertEquals(
      FormDocument.read[IntrospectionRequest]("token=t&token_type_hint=&other=1&other=2"),
      SecurityToken.either("t").map(IntrospectionRequest(_))
    )
    refusesForm[IntrospectionRequest]("token=a&token=b", "token: Should not be sent more than once")
    refusesForm[IntrospectionRequest]("token=", "token: Is missing")
  }

  test("FormDocument: an error does not repeat the value") {
    val decodeResult = FormDocument.read[IntrospectionRequest]("token=secr%C3%A9t&token_type_hint=x")
    assert(
      decodeResult.left.exists(message => message.startsWith("token: ") && !message.contains("secr")),
      decodeResult
    )
  }

  test("ClientAuthentication: the examples of RFC 6749 section 2.3.1 and RFC 7521 section 4.2") {
    keepsForm[ClientAuthentication]("client_id=s6BhdRkqt3&client_secret=7Fjfp0ZBr1KtDRbnfVdmIw")
    keepsForm[ClientAuthentication]("client_id=1406020730")
    val jwt = "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
    keepsForm[ClientAuthentication](s"client_assertion_type=$jwt&client_assertion=a.b.c")
    keepsForm[ClientAuthentication](s"client_assertion_type=$jwt&client_assertion=a.b.c&client_id=x")
    assertEquals(
      FormDocument.read[ClientAuthentication]("grant_type=client_credentials"),
      Right(ClientAuthentication.Absent)
    )
    refusesForm[ClientAuthentication]("client_secret=s", "client_id: Is missing")
    refusesForm[ClientAuthentication]("client_assertion=a.b.c", "client_assertion_type: Is missing")
    refusesForm[ClientAuthentication](s"client_assertion_type=$jwt", "client_assertion: Is missing")
    refusesForm[ClientAuthentication]("client_id=x&client_secret=s&client_assertion=a.b.c", "both")
  }

  test("IntrospectionRequest: the example of RFC 7662 section 2.1") {
    keepsForm[IntrospectionRequest]("token=mF_9.B5f-4.1JqM&token_type_hint=access_token")
  }
}
