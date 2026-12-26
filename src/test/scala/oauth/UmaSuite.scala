package oauth

import oauth.uma.*
import testkit.TypeSuite
import oauth.introspection.*

/** The examples of User-Managed Access (UMA) 2.0. */
class UmaSuite extends TypeSuite {
  private val grantType = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Auma-ticket"

  test("the credentials do not print their value") {
    hidesItsValue(PermissionTicket.either("a"), ClaimToken.either("a"))
  }

  test("the token request (Grant section 3.3.1)") {
    keepsForm[TokenRequest](s"""$grantType&ticket=016f84e8-f9b9-11e0-bd6f-0021cc6004de&claim_token=eyj0
      &claim_token_format=http%3A%2F%2Fopenid.net%2Fspecs%2Fopenid-connect-core-1_0.html%23IDToken
      &pct=c2F2ZWRjb25zZW50&rpt=sbjsbhs(%2FSSJHBSUSSJHVhjsgvhsgvshgsv&scope=read""")
    refusesForm[TokenRequest](grantType, "ticket: Is missing")
    refusesForm[TokenRequest](s"$grantType&ticket=a&claim_token=b", "claim_token_format: Is missing")
    refusesForm[TokenRequest](s"$grantType&ticket=a&claim_token_format=b", "claim_token: Is missing")
  }

  test("the errors with a new ticket (Grant section 3.3.6)") {
    keepsEverything[ErrorResponse](
      """|{
         |  "error": "need_info",
         |  "ticket": "ZXJyb3JfZGV0YWlscw==",
         |  "required_claims": [{
         |    "claim_token_format": ["http://openid.net/specs/openid-connect-core-1_0.html#IDToken"],
         |    "claim_type": "urn:oid:0.9.2342.19200300.100.1.3",
         |    "friendly_name": "email",
         |    "issuer": ["https://example.com/idp"],
         |    "name": "email23423453ou453"
         |  }]
         |}""".stripMargin
    )
    keepsEverything[ErrorResponse](
      """|{"error": "need_info", "ticket": "ZXJyb3JfZGV0YWlscw==",
         | "redirect_user": "https://as.example.com/rqp_claims?id=2346576421"}""".stripMargin
    )
    keepsEverything[ErrorResponse]("""{"error":"request_submitted","ticket":"ZXJyb3JfZGV0YWlscw==","interval":5}""")
  }

  test("asking the user for claims (Grant sections 3.3.2 and 3.3.3)") {
    keepsForm[ClaimsInteractionRequest]("""client_id=some_client_id&ticket=016f84e8-f9b9-11e0-bd6f-0021cc6004de
      &claims_redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fredirect_claims&state=abc""")
    keepsForm[ClaimsInteractionResponse]("ticket=cHJpdmFjeSBpcyBjb250ZXh0LCBjb250cm9s&state=abc")
    keepsForm[ClaimsInteractionResponse]("error=access_denied&state=abc")
    refusesForm[ClaimsInteractionResponse]("state=abc", "ticket: Is missing")
  }

  test("registering a resource (Federated Authorization section 3)") {
    val members = """|"resource_scopes": ["view", "http://photoz.example.com/dev/scopes/print"],
                     |"description": "Collection of digital photographs",
                     |"icon_uri": "http://www.example.com/icons/flower.png",
                     |"name": "Photo Album",
                     |"type": "http://www.example.com/rsrcs/photoalbum"""".stripMargin
    keepsEverything[ResourceDescription](s"{$members}")
    keepsEverything[ResourceRegistrationResponse](
      """{"_id": "KX3A-39WE", "user_access_policy_uri": "http://as.example.com/rs/222/resource/KX3A-39WE/policy"}"""
    )
    keepsEverything[RegisteredResource](s"""{"_id": "KX3A-39WE", $members}""")
    assertEquals(
      JsonDocument.read[List[ResourceId]]("""["KX3A-39WE", "9UQU-DUWW"]"""),
      Right(List(ResourceId("KX3A-39WE"), ResourceId("9UQU-DUWW")))
    )
    refuses[ResourceDescription]("""{"name": "a"}""", "resource_scopes")
  }

  test("asking for permissions, one or several (Federated Authorization section 4)") {
    val one   = """{"resource_id": "112210f47de98100", "resource_scopes": ["view"]}"""
    val two   = """{"resource_id": "7b727369647d", "resource_scopes": []}"""
    val asked = JsonDocument.read[PermissionRequest](_: String)
    keepsEverything[PermissionRequest](one)
    assertEquals(asked(s"[$one, $two]").map(_.permissions.size), Right(2))
    assertEquals(asked(s"[$one, $two]").flatMap(found => asked(JsonDocument.write(found))), asked(s"[$one, $two]"))
    assert(asked("[]").isLeft)
    keepsEverything[PermissionResponse]("""{"ticket": "016f84e8-f9b9-11e0-bd6f-0021cc6004de"}""")
  }

  test("the permissions of an introspection response (Federated Authorization section 5.1.1)") {
    val permission = """{"resource_id":"112210f47de98100","resource_scopes":["view"],"exp":1419356238}"""
    val found      = JsonDocument
      .read[IntrospectionResponse](s"""{"active":true,"permissions":[$permission]}""")
      .map(_.permissions.toList.flatten.map(_.json))
    assertEquals(found, Right(List(permission)))
    keepsEverything[GrantedPermission](permission)
  }
}
