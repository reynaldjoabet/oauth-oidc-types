package oauth

import oauth.device.DeviceAuthorizationRequest
import oauth.registration.ClientUpdateRequest
import testkit.TypeSuite
import oauth.introspection.*
import oauth.jar.*
import oauth.revocation.*

class OAuthRequestsSuite extends TypeSuite {
  private def read(form: String): Either[String, TokenRequest] = FormDocument.read[TokenRequest](form)

  test("FormParameters: encoding as in RFC 6749 appendix B") {
    val text = FormParameters("a" -> " %&+\u00a3\u20ac")
    assertEquals(text.render, "a=+%25%26%2B%C2%A3%E2%82%AC")
    assertEquals(FormParameters.either(text.render), Right(text))
    assertEquals(FormParameters.either("a=1&&b&c=x=y").map(_.entries), Right(List("a" -> "1", "b" -> "", "c" -> "x=y")))
    assertEquals(FormParameters.either(""), Right(FormParameters()))
    assert(FormParameters.either("a=%").isLeft && FormParameters.either("a=%zz").isLeft)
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
      FormDocument.read[RevocationRequest]("token=t&token_type_hint=&other=1&other=2"),
      SecurityToken.either("t").map(RevocationRequest(_))
    )
    refusesForm[RevocationRequest]("token=a&token=b", "token: Should not be sent more than once")
    refusesForm[RevocationRequest]("token=", "token: Is missing")
  }

  test("FormDocument: an error does not repeat the value") {
    val found = FormDocument.read[RevocationRequest]("token=secr%C3%A9t&token_type_hint=x")
    assert(found.left.exists(message => message.startsWith("token: ") && !message.contains("secr")), found)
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

  test("ClientAuthentication: is written with a request, and a client id that both have is there once") {
    val request = AuthorizationRequest(ClientId("x"), ResponseType.Code)
    val client  = ClientSecret.either("s").map(ClientAuthentication.ClientSecretPost(ClientId("x"), _))
    assertEquals(
      client.map(FormDocument.write(request, _)),
      Right("client_id=x&response_type=code&client_secret=s")
    )
  }

  test("AuthorizationRequest: the examples of RFC 6749 and RFC 9126") {
    keepsForm[AuthorizationRequest]("""response_type=code&client_id=s6BhdRkqt3&state=xyz
      &redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb""")
    keepsForm[AuthorizationRequest]("""response_type=code&state=af0ifjsldkj&client_id=s6BhdRkqt3
      &redirect_uri=https%3A%2F%2Fclient.example.org%2Fcb&code_challenge=K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U
      &code_challenge_method=S256&scope=account-information""")
  }

  test("AuthorizationRequest: every parameter") {
    keepsForm[AuthorizationRequest]("""client_id=x&response_type=code&redirect_uri=com.example.app%3A%2Fcb&scope=a+b
      &state=s&response_mode=form_post&code_challenge=K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U
      &code_challenge_method=S256&resource=https%3A%2F%2Fa.example%2F&resource=https%3A%2F%2Fb.example%2F
      &authorization_details=%5B%7B%22type%22%3A%22account%22%7D%5D
      &dpop_jkt=0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I&acr_values=phrh+phr&max_age=0
      &grant_id=TSdqirmAxDa0_-DB_1bASQ&grant_management_action=merge""")
  }

  test("AuthorizationRequest: what is refused") {
    refusesForm[AuthorizationRequest]("response_type=code", "client_id: Is missing")
    refusesForm[AuthorizationRequest]("client_id=x", "response_type: Is missing")
    refusesForm[AuthorizationRequest](
      "client_id=x&response_type=code&redirect_uri=javascript%3Aalert(1)",
      "redirect_uri: "
    )
    refusesForm[AuthorizationRequest]("client_id=x&response_type=code&max_age=-1", "max_age: ")
    refusesForm[AuthorizationRequest]("client_id=x&response_type=code&max_age=a", "max_age: Should be a whole number")
    refusesForm[AuthorizationRequest]("client_id=x&response_type=code&acr_values=a++b", "acr_values: ")
    refusesForm[AuthorizationRequest](
      "client_id=x&response_type=code&authorization_details=%7B%7D",
      "authorization_details: "
    )
    refusesForm[AuthorizationRequest]("client_id=x&response_type=code&request=a.b.c", "IndirectAuthorizationRequest")
    refusesForm[AuthorizationRequest](
      "client_id=x&response_type=code&request_uri=urn%3Aa",
      "IndirectAuthorizationRequest"
    )
  }

  test("IndirectAuthorizationRequest: by value, by reference, and not both") {
    keepsForm[IndirectAuthorizationRequest]("client_id=s6BhdRkqt3&request=eyJ.a.b")
    keepsForm[IndirectAuthorizationRequest]("""client_id=s6BhdRkqt3
      &request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3A6esc_11ACC5bwc014ltc14eY22c""")
    refusesForm[IndirectAuthorizationRequest]("client_id=x&request=a.b.c&request_uri=urn%3Aa", "both")
    refusesForm[IndirectAuthorizationRequest]("client_id=x&response_type=code", "Should have")
    refusesForm[IndirectAuthorizationRequest]("request=a.b.c", "client_id: Is missing")
  }

  test("AuthorizationResponse: the examples of RFC 6749 and RFC 9207") {
    keepsForm[AuthorizationResponse]("code=SplxlOBeZQQYbYS6WxSbIA&state=xyz")
    keepsForm[AuthorizationResponse]("access_token=2YotnFZFEjr1zCsicMWpAA&state=xyz&token_type=example&expires_in=3600")
    keepsForm[AuthorizationResponse](
      "code=x1848ZT64p4IirMPT0R-X3141MFPTuBX-VFL_cvaplMH58&state=ZWVlNDBlYzA1NjdkMDNhYjg3ZjUxZjAyNGQzMTM2NzI" +
        "&iss=https%3A%2F%2Fhonest.as.example"
    )
    assertEquals(
      FormDocument.read[AuthorizationResponse]("error=access_denied&state=xyz"),
      Right(AuthorizationResponse.Refused(ErrorCode.AccessDenied, state = Some(State("xyz"))))
    )
    keepsForm[AuthorizationResponse]("error=access_denied&error_description=No&state=xyz&iss=https%3A%2F%2Fa.example")
  }

  test("TokenRequest: the examples of the RFCs, each as its own case") {
    val codeForm = """grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA
      &redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb"""
    val grants   = List(
      codeForm                                                                                   -> "AuthorizationCode",
      "grant_type=refresh_token&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA"                            -> "RefreshToken",
      "grant_type=client_credentials"                                                            -> "ClientCredentials",
      "grant_type=password&username=johndoe&password=A3ddj3w"                                    -> "Password",
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=eyJ.a.b"       -> "JwtBearer",
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=GmRhmhcxhw" -> "DeviceCode",
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Auma-ticket&ticket=016f84e8-f9b9"    -> "UmaTicket",
      "grant_type=urn%3Aopenid%3Aparams%3Agrant-type%3Aciba&auth_req_id=1c266114"                -> "Other"
    )
    grants.foreach { (form, name) =>
      keepsForm[TokenRequest](form)
      assertEquals(FormDocument.read[TokenRequest](parameters(form)).map(_.productPrefix), Right(name))
    }
  }

  test("TokenRequest: the parameters of extensions") {
    keepsForm[TokenRequest](s"""grant_type=authorization_code&code=c&code_verifier=${"a" * 43}
      &resource=https%3A%2F%2Fa.example%2F&authorization_details=%5B%7B%22type%22%3A%22account%22%7D%5D""")
    keepsForm[TokenRequest]("grant_type=refresh_token&refresh_token=r&scope=a&resource=urn%3Aa&resource=urn%3Ab")
  }

  test("TokenRequest: a token exchange, with an actor token only together with its type") {
    val access   = "urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
    val exchange = s"""grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
      &subject_token=accVkjcJyb4BWCxGsndESCJQbdFMogUC5PbRDqceLTC&subject_token_type=$access"""
    keepsForm[TokenRequest](s"$exchange&resource=https%3A%2F%2Fbackend.example.com%2Fapi")
    keepsForm[TokenRequest](s"""$exchange&actor_token=a&actor_token_type=$access&requested_token_type=$access
      &audience=a&audience=b&scope=s""")
    refusesForm[TokenRequest](s"$exchange&actor_token=a", "actor_token_type: Is missing")
    refusesForm[TokenRequest](s"$exchange&actor_token_type=$access", "actor_token: Is missing")
  }

  test("TokenRequest: what is refused") {
    refusesForm[TokenRequest]("code=a", "grant_type: Is missing")
    refusesForm[TokenRequest]("grant_type=authorization_code", "code: Is missing")
    refusesForm[TokenRequest]("grant_type=authorization_code&grant_type=password&code=a", "grant_type: ")
    refusesForm[TokenRequest]("grant_type=authorization_code&code=a&code=b", "code: ")
    refusesForm[TokenRequest]("grant_type=authorization_code&code=a&code_verifier=short", "code_verifier: ")
    refusesForm[TokenRequest]("grant_type=password&username=u", "password: Is missing")
  }

  test("TokenRequest: does not print its credentials") {
    val forms = List(
      "grant_type=password&username=u&password=hunter2",
      "grant_type=refresh_token&refresh_token=hunter2",
      "grant_type=authorization_code&code=hunter2",
      "grant_type=x&secret=hunter2"
    )
    forms.foreach(form => assert(!read(form).toString.contains("hunter2"), read(form).toString))
  }

  test("introspection, revocation and device authorization: the examples of RFC 7662, 7009 and 8628") {
    keepsForm[IntrospectionRequest]("token=mF_9.B5f-4.1JqM&token_type_hint=access_token")
    keepsForm[RevocationRequest]("token=45ghiukldjahdnhzdauz&token_type_hint=refresh_token")
    keepsForm[DeviceAuthorizationRequest]("scope=example_scope")
    keepsForm[DeviceAuthorizationRequest]("")
  }

  test("ClientUpdateRequest: the example of RFC 7592 section 2.2") {
    keepsEverything[ClientUpdateRequest](
      """|{
         |  "client_id": "s6BhdRkqt3",
         |  "client_secret": "cf136dc3c1fc93f31185e5885805d",
         |  "redirect_uris": ["https://client.example.org/callback", "https://client.example.org/alt"],
         |  "grant_types": ["authorization_code", "refresh_token"],
         |  "token_endpoint_auth_method": "client_secret_basic",
         |  "jwks_uri": "https://client.example.org/my_public_keys.jwks",
         |  "client_name": "My New Example",
         |  "logo_uri": "https://client.example.org/newlogo.png"
         |}""".stripMargin
    )
    refuses[ClientUpdateRequest]("""{"client_name": "a"}""", "client_id")
  }

  test("the example of the README") {
    val answer = read("grant_type=authorization_code") match {
      case Right(TokenRequest.AuthorizationCode(_, _, _, _, _)) => "code"
      case Right(TokenRequest.Other(grantType, _))              => grantType
      case Right(_)                                             => "another"
      case Left(message)                                        => message
    }
    assertEquals(answer, "code: Is missing")
    assertEquals(
      FormDocument.write(TokenRequest.ClientCredentials(), ClientAuthentication.ClientIdOnly(ClientId("s6BhdRkqt3"))),
      "grant_type=client_credentials&client_id=s6BhdRkqt3"
    )
  }
}
