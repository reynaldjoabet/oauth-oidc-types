package oidc

import testkit.{RegisteredMembers, TypeSuite}
import oauth.*
import oauth.jose.*
import oidc.ciba.*
import oidc.logout.*
import oidc.nativesso.*
import oidc.jarm.*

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

  test("AuthorizationResponseClaims, with the examples of the specification") {
    def claims(more: String) =
      s"""{"iss":"https://accounts.example.com","aud":"s6BhdRkqt3","exp":1311281970,"state":"S8NJ7uqk5fY4EjNv",$more}"""
    keepsEverything[AuthorizationResponseClaims](claims(""""code":"PyyFaux2o7Q0YfXBU32jhw.5FXSQpvr8akv9CeRDSd0QA""""))
    keepsEverything[AuthorizationResponseClaims](
      claims(""""error":"access_denied","error_description":"d","error_uri":"https://x.example/e"""")
    )
    keepsEverything[AuthorizationResponseClaims](
      claims(
        """"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"Bearer","expires_in":3600,"scope":"openid",
          |"id_token":"eyJhbGciOiJub25lIn0.e30.c2ln","session_state":"s"""".stripMargin
      )
    )
    refuses[AuthorizationResponseClaims]("""{"iss":"https://x.example","aud":"c","code":"a"}""", "exp")
  }

  test("NativeSsoTokenResponse, based on the example of the draft") {
    val exchanged =
      """"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"Bearer","expires_in":3600,
        |"refresh_token":"tGzv3JOkF0XG5Qx2TlKWIA",
        |"issued_token_type":"urn:ietf:params:oauth:token-type:access_token"""".stripMargin
    val withSecret = s"""{$exchanged,"id_token":"a.b.c","device_secret":"casdfgarfgasdfg"}"""
    keepsEverything[NativeSsoTokenResponse](withSecret)
    // Both are optional after an exchange
    keepsEverything[NativeSsoTokenResponse](s"{$exchanged}")
    assert(!JsonDocument.read[NativeSsoTokenResponse](withSecret).toString.contains("casdfgarfgasdfg"))
    refuses[NativeSsoTokenResponse]("""{"id_token":"a.b.c","device_secret":"s"}""", "access_token")
  }

  test("what Native SSO adds to the ID token and to the metadata") {
    keepsEverything[IdTokenClaims](
      """{"iss":"https://op.example","sub":"s","aud":"c","exp":2,"iat":1,"sid":"08a5019c","ds_hash":"any text"}"""
    )
    keepsEverything[OpenIdMetadata](
      """{"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],
        |"native_sso_supported":true}""".stripMargin
    )
  }

  test("BackchannelAuthenticationResponse") {
    keepsEverything[BackchannelAuthenticationResponse](
      """{"auth_req_id":"1c266114-a1be-4252-8ad1-04986c5b9ac1","expires_in":120,"interval":2}"""
    )
  }

  test("ClaimsRequest, with the example of the specification") {
    val json =
      """{"userinfo":{"given_name":{"essential":true},"nickname":null,"email":{"essential":true},
        |"email_verified":{"essential":true},"picture":null,"http://example.info/claims/groups":null},
        |"id_token":{"auth_time":{"essential":true},"acr":{"values":["urn:mace:incommon:iap:silver"]}}}""".stripMargin
    val decodedClaimsRequest = JsonDocument.read[ClaimsRequest](json)
    // The order of the claims may change, so what was read is compared, and not the text
    assertEquals(
      decodedClaimsRequest.map(JsonDocument.write).flatMap(JsonDocument.read[ClaimsRequest](_)),
      decodedClaimsRequest
    )
    assertEquals(
      decodedClaimsRequest.map(_.userinfo.map(_.keySet.map(name => name: String))),
      Right(
        Some(Set("given_name", "nickname", "email", "email_verified", "picture") + "http://example.info/claims/groups")
      )
    )
    assertEquals(
      decodedClaimsRequest.map(_.userinfo.flatMap(_.get(ClaimName.Nickname))),
      Right(Some(ClaimRequest.Voluntary))
    )
    assertEquals(
      decodedClaimsRequest.map(_.idToken),
      Right(
        Some(
          Map(
            ClaimName.AuthTime -> ClaimRequest.Essential,
            ClaimName.Acr      -> ClaimRequest(values = Some(List(JsonValue("urn:mace:incommon:iap:silver"))))
          )
        )
      )
    )
    keepsEverything[ClaimsRequest]("""{"id_token":{"sub":{"value":"248289761001"}}}""")
    assertEquals(
      JsonDocument.read[ClaimsRequest]("""{"id_token":{"acr":{"essential":false}},"x":1}"""),
      Right(ClaimsRequest(idToken = Some(Map(ClaimName.Acr -> ClaimRequest.Voluntary))))
    )
    refuses[ClaimsRequest]("""{"id_token":{"acr":true}}""", "expected")
    refuses[ClaimsRequest]("""{"id_token":{"":null}}""", "")
  }

  test("the claims that a scope asks for") {
    import StandardScope.*
    assertEquals(claims(Scope(OpenId, OfflineAccess, DeviceSso, Doc)), Set.empty[ClaimName])
    assertEquals(claims(Scope(Email, Address)), Set(ClaimName.Email, ClaimName.EmailVerified, ClaimName.Address))
    // Together they are all the claims about the person
    val scopeClaimNames = claims(Scope(Profile, Email, Address, Phone)).map(name => name: String)
    assertEquals(
      scopeClaimNames,
      StandardClaims().productElementNames.map(_.replaceAll("([A-Z])", "_$1").toLowerCase).toSet
    )
  }
}
