package oidc

import oauth.JsonDocument
import testkit.{RegisteredMembers, TypeSuite}

class OidcDocumentsSuite extends TypeSuite {

  test("every registered member is read and written again") {
    keepsEverything[OpenIdProviderMetadata](RegisteredMembers.OpenIdProvider)
    keepsEverything[OpenIdClientMetadata](RegisteredMembers.OpenIdClient)
  }

  test("a provider needs the members of both specifications") {
    refuses[OpenIdProviderMetadata](
      """{"issuer":"https://op.example","response_types_supported":["code"]}""",
      "subject_types"
    )
    refuses[OpenIdProviderMetadata](
      """{"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}""",
      "issuer"
    )
  }

  test("an ID token next to a token response") {
    val json = """{"access_token":"s3cr3t","token_type":"Bearer","expires_in":3600,"id_token":"s3cr3t.b.c"}"""
    keepsEverything[OpenIdTokenResponse](json)
    assert(!JsonDocument.read[OpenIdTokenResponse](json).toString.contains("s3cr3t"))
    refuses[OpenIdTokenResponse]("""{"access_token":"t","token_type":"Bearer"}""", "id_token")
  }

  test("IdTokenClaims") {
    keepsEverything[IdTokenClaims](
      """{"iss":"https://op.example","sub":"24400320","aud":"c","exp":2,"iat":1,"auth_time":1,"nonce":"n-0S6_WzA2Mj",
        |"acr":"urn:mace:incommon:iap:silver","amr":["pwd"],"azp":"c","at_hash":"77QmUPtjPfzWtF2AnpK9RQ",
        |"c_hash":"LDktKdoQak3Pk0cnXxCltA","sid":"08a5019c"}""".stripMargin
    )
    refuses[IdTokenClaims]("""{"iss":"https://op.example","sub":"","aud":"c","exp":2,"iat":1}""", "255 ASCII")
  }

  test("UserInfoResponse and StandardClaims") {
    keepsEverything[UserInfoResponse](
      """{"sub":"248289761001","name":"Jane Doe","given_name":"Jane","family_name":"Doe","middle_name":"M",
        |"nickname":"J","preferred_username":"j.doe","profile":"https://x.example/jane","picture":"http://x.example/me.jpg",
        |"website":"https://jane.example","email":"janedoe@example.com","email_verified":true,"gender":"female",
        |"birthdate":"0000-10-31","zoneinfo":"Europe/Paris","locale":"en-US","phone_number":"+1 (425) 555-1212",
        |"phone_number_verified":false,"updated_at":1700000000,
        |"address":{"formatted":"1 Road\nTown","street_address":"1 Road","locality":"Town","region":"R",
        |"postal_code":"1","country":"C"}}""".stripMargin
    )
    keepsEverything[UserInfoResponse]("""{"sub":"248289761001"}""")
    refuses[UserInfoResponse]("""{"name":"Jane Doe"}""", "sub")
  }

  test("LogoutTokenClaims") {
    def claims(more: String, event: String = "http://schemas.openid.net/event/backchannel-logout") =
      s"""{"iss":"https://op.example","aud":"c","iat":1,"exp":2,"jti":"j","events":{"$event":{}}$more}"""
    def check(json: String) = JsonDocument.read[LogoutTokenClaims](json).flatMap(LogoutTokenClaims.check)
    keepsEverything[LogoutTokenClaims](claims(""","sub":"s","sid":"i","nonce":"n""" + "\""))
    assert(check(claims(""","sub":"s""" + "\"")).isRight)
    assert(check(claims(""","sid":"i""" + "\"")).isRight)
    assertEquals(check(claims("")), Left("Should have a sub, a sid or both"))
    assertEquals(check(claims(""","sub":"s","nonce":"n""" + "\"")), Left("Should not have a nonce"))
    assert(check(claims(""","sub":"s""" + "\"", "other")).left.exists(_.startsWith("events should contain")))
  }

  test("BackchannelAuthenticationResponse") {
    keepsEverything[BackchannelAuthenticationResponse](
      """{"auth_req_id":"1c266114-a1be-4252-8ad1-04986c5b9ac1","expires_in":120,"interval":2}"""
    )
  }
}
