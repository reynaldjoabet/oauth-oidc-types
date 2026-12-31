package oidc

import oauth.*
import oidc.ciba.*
import oidc.federation.*
import oidc.issuance.*
import oidc.logout.*
import testkit.TypeSuite
import oidc.jarm.*

class OidcRequestsSuite extends TypeSuite {
  test("the credentials do not print their value") {
    hidesItsValue(AuthorizationResponseJwt.either("a.b.c"), LoginHintToken.either("a"))
  }

  test("OpenIdAuthenticationRequest: the example of Core section 3.1.2.1, and every parameter") {
    keepsForm[OpenIdAuthenticationRequest]("""response_type=code&scope=openid%20profile%20email&client_id=s6BhdRkqt3
      &state=af0ifjsldkj&redirect_uri=https%3A%2F%2Fclient.example.org%2Fcb""".replace("profile%20email", "x"))
    val form = """client_id=x&response_type=code+id_token&scope=openid&nonce=n-0S6_WzA2Mj&display=page
      &prompt=login+consent&max_age=3600&ui_locales=fr-CA+fr+en&claims_locales=de&id_token_hint=a.b.c&login_hint=a%40b.c
      &acr_values=phr&claims=%7B%22id_token%22%3A%7B%22auth_time%22%3A%7B%22essential%22%3Atrue%7D%7D%7D
      &registration=%7B%22client_name%22%3A%22A%22%7D"""
    keepsForm[OpenIdAuthenticationRequest](form)
    assertEquals(
      FormDocument.read[OpenIdAuthenticationRequest](parameters(form)).map(_.uiLocales.toList.flatten),
      Right(List(LanguageTag("fr-CA"), LanguageTag("fr"), LanguageTag("en")))
    )
  }

  test("OpenIdAuthenticationRequest: what is refused") {
    val baseRequest = "client_id=x&response_type=code"
    refusesForm[OpenIdAuthenticationRequest]("response_type=code&nonce=a", "client_id: Is missing")
    refusesForm[OpenIdAuthenticationRequest](s"$baseRequest&nonce=a&nonce=b", "nonce: ")
    refusesForm[OpenIdAuthenticationRequest](s"$baseRequest&claims=a", "claims: ")
    refusesForm[OpenIdAuthenticationRequest](s"$baseRequest&request=a.b.c", "IndirectAuthorizationRequest")
  }

  test("authorization responses: the examples of Core and JARM") {
    keepsForm[OpenIdAuthorizationResponse](
      """access_token=SlAV32hkKG&token_type=bearer&id_token=eyJ0.eyJ1.c&expires_in=3600
      &state=af0ifjsldkj&session_state=a.b"""
    )
    keepsForm[OpenIdAuthorizationResponse]("error=login_required&state=af0ifjsldkj")
    keepsForm[JwtAuthorizationResponse]("response=eyJraWQ.eyJhdWQ.c2ln")
    refusesForm[JwtAuthorizationResponse]("code=a", "response: Is missing")
  }

  test("LoginInitiationRequest (Core section 4)") {
    keepsForm[LoginInitiationRequest](
      "iss=https%3A%2F%2Fop.example&login_hint=a%40b.c&target_link_uri=https%3A%2F%2Frp.example%2Fx"
    )
    refusesForm[LoginInitiationRequest]("iss=http%3A%2F%2Fop.example", "iss: ")
  }

  test("logout, started by the client, or told to it in both ways") {
    keepsForm[LogoutRequest]("""id_token_hint=a.b.c&logout_hint=a%40b.c&client_id=x
      &post_logout_redirect_uri=https%3A%2F%2Frp.example%2Fout&state=s&ui_locales=fr+en""")
    keepsForm[LogoutRequest]("")
    keepsForm[LogoutResponse]("state=s")
    keepsForm[BackchannelLogoutRequest]("logout_token=eyJhbGci.eyJpc3Mi.T3BlbklE")
    refusesForm[BackchannelLogoutRequest]("logout_token=a", "logout_token: ")
    keepsForm[FrontchannelLogoutRequest](
      "iss=https%3A%2F%2Fserver.example.com&sid=08a5019c-17e1-4977-8f42-65a12843ea02"
    )
    keepsForm[FrontchannelLogoutRequest]("")
    refusesForm[FrontchannelLogoutRequest]("sid=a", "iss: Is missing")
    refusesForm[FrontchannelLogoutRequest]("iss=https%3A%2F%2Fserver.example.com", "sid: Is missing")
  }

  test("BackchannelAuthenticationRequest: the example of CIBA section 7.1, and every parameter") {
    keepsForm[BackchannelAuthenticationRequest]("""scope=email%20example-scope%20openid
      &client_notification_token=8d67dc78-7faa-4d41-aabd-67707b374255&binding_message=W4SCT&login_hint_token=eyJ.a.b""")
    keepsForm[BackchannelAuthenticationRequest]("""scope=openid&login_hint=a&acr_values=phr&user_code=1234
      &requested_expiry=120&resource=urn%3Aa&authorization_details=%5B%7B%22type%22%3A%22account%22%7D%5D
      &grant_id=g&grant_management_action=merge""")
  }

  test("BackchannelAuthenticationRequest: exactly one hint, and no request next to the parameters") {
    refusesForm[BackchannelAuthenticationRequest]("scope=openid", "exactly one")
    refusesForm[BackchannelAuthenticationRequest]("scope=openid&login_hint=a&id_token_hint=a.b.c", "exactly one")
    refusesForm[BackchannelAuthenticationRequest]("scope=openid&login_hint=a&requested_expiry=0", "requested_expiry: ")
    refusesForm[BackchannelAuthenticationRequest]("scope=openid&login_hint=a&request=a.b.c", "Signed")
    keepsForm[SignedBackchannelAuthenticationRequest]("request=eyJ.a.b")
    assert(FormDocument.read[SignedBackchannelAuthenticationRequest]("request=a.b.c&client_id=x").isRight)
    refusesForm[SignedBackchannelAuthenticationRequest]("request=a.b.c&scope=openid&login_hint=a", "login_hint, scope")
  }

  test("the grant types outside of TokenRequest are read from its Other") {
    val ciba = "grant_type=urn%3Aopenid%3Aparams%3Agrant-type%3Aciba&auth_req_id=1c266114-a1be-4252-8ad1-04986c5b9ac1"
    val preAuthorizedCodeForm = """grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code
      &pre-authorized_code=SplxlOBeZQQYbYS6WxSbIA&tx_code=493536"""
    keepsForm[CibaTokenRequest](ciba)
    keepsForm[PreAuthorizedCodeTokenRequest](preAuthorizedCodeForm)
    FormDocument.read[TokenRequest](parameters(preAuthorizedCodeForm)) match {
      case Right(TokenRequest.Other(GrantType.PreAuthorizedCode, grantParameters)) =>
        assert(FormDocument.read[PreAuthorizedCodeTokenRequest](grantParameters).isRight)
      case other => fail(other.toString)
    }
    refusesForm[CibaTokenRequest]("grant_type=password&auth_req_id=a", "grant_type: Should be urn:openid")
    refusesForm[CibaTokenRequest]("auth_req_id=a", "grant_type: Is missing")
    refusesForm[PreAuthorizedCodeTokenRequest](
      "grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code",
      "pre-authorized_code: Is missing"
    )
  }

  test("what CIBA sends to the client (sections 10.2, 10.3.1 and 12)") {
    val authRequestIdMember = """"auth_req_id": "1c266114-a1be-4252-8ad1-04986c5b9ac1""""
    keepsEverything[PingCallback](s"{$authRequestIdMember}")
    keepsEverything[PushCallback](
      s"""{$authRequestIdMember, "access_token": "G5kXH2wHvUra0sHlDy1iTkDJgsgUO1bN", "token_type": "Bearer",
         | "refresh_token": "4bwc0ESC_IAhflf-ACC_vjD_ltc11ne-8gFPfA2Kx16", "expires_in": 120,
         | "id_token": "eyJ.eyJ.sig"}""".stripMargin
    )
    keepsEverything[PushErrorCallback](
      s"""{"error": "expired_token", "error_description": "Too late", "error_uri": "https://as.example/errors", $authRequestIdMember}"""
    )
    refuses[PushCallback](s"""{$authRequestIdMember, "access_token": "a", "token_type": "Bearer"}""", "id_token")
  }

  test("the requests of a federation (OpenID Federation section 8)") {
    val trustMarkTypeParameter = "trust_mark_type=https%3A%2F%2Fwww.spid.gov.it%2Fcertification%2Frp"
    keepsForm[SubordinateStatementRequest]("sub=https%3A%2F%2Fsunet%2Ese")
    keepsForm[SubordinateListRequest]("")
    keepsForm[SubordinateListRequest](
      s"entity_type=openid_provider&entity_type=openid_relying_party&trust_marked=true&intermediate=false&$trustMarkTypeParameter"
    )
    refusesForm[SubordinateListRequest]("intermediate=yes", "intermediate: ")
    keepsForm[ResolveRequest]("""sub=https%3A%2F%2Fop.example.it%2Fspid&entity_type=openid_provider
      &trust_anchor=https%3A%2F%2Fswamid.se""")
    refusesForm[ResolveRequest]("sub=https%3A%2F%2Fop.example.it", "trust_anchor: Is missing")
    keepsForm[TrustMarkStatusRequest]("trust_mark=eyJ0eXAi.a.b")
    keepsForm[TrustMarkedListRequest](trustMarkTypeParameter)
    keepsForm[TrustMarkRequest](s"$trustMarkTypeParameter&sub=https%3A%2F%2Frp.example.it%2Fspid")
    refusesForm[TrustMarkRequest](trustMarkTypeParameter, "sub: Is missing")
    assertEquals(
      JsonDocument.read[List[EntityId]]("""["https://ntnu.andreas.labs.uninett.no"]"""),
      Right(List(EntityId("https://ntnu.andreas.labs.uninett.no")))
    )
  }

  test("CredentialAuthorizationRequest and CredentialOfferRequest (Credential Issuance sections 4.1 and 5.1)") {
    keepsForm[CredentialAuthorizationRequest](
      """response_type=code&scope=UniversityDegreeCredential&client_id=s6BhdRkqt3
      &resource=https%3A%2F%2Fcredential-issuer.example.com&issuer_state=eyJhbGci"""
    )
    val offer = "credential_offer=%7B%22credential_issuer%22:%22https://credential-issuer.example.com%22," +
      "%22credential_configuration_ids%22:%5B%22org.iso.18013.5.1.mDL%22%5D%7D"
    val link =
      "credential_offer_uri=https%3A%2F%2Fserver%2Eexample%2Ecom%2Fcredential-offer%2FGkurKxf5T0Y-mnPFCHqWOMiZi4VS138cQO_V7PZHAdM"
    keepsForm[CredentialOfferRequest](offer)
    keepsForm[CredentialOfferRequest](link)
    refusesForm[CredentialOfferRequest](s"$offer&$link", "either")
    refusesForm[CredentialOfferRequest]("", "either")
  }
}
