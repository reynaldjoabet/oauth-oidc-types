package oauth

import oauth.grants.*
import oauth.metadata.AuthorizationServerMetadata
import testkit.TypeSuite

class GrantManagementSuite extends TypeSuite {
  rule("GrantId", GrantId.either)("TSdqirmAxDa0_-DB_1bASQ", "a.b~c")("", "a/b", "a b", "a?b", "a" * 4001)

  test("GrantStatus: the example of section 6.4") {
    val json = """|{
                  |  "scopes": [
                  |    {"scope": "contacts read", "resource": ["https://rs.example.com/api1"]},
                  |    {"scope": "write", "resource": ["https://rs.example.com/api2", "https://rs.example.com/api3"]},
                  |    {"scope": "openid"}
                  |  ],
                  |  "claims": ["given_name", "nickname", "email", "email_verified"],
                  |  "authorization_details": [
                  |    {
                  |      "type": "account_information",
                  |      "actions": ["list_accounts", "read_balances", "read_transactions"],
                  |      "locations": ["https://example.com/accounts"]
                  |    }
                  |  ],
                  |  "created_at": 1356123600,
                  |  "last_updated_at": 1356123600,
                  |  "expires_at": 1356123600,
                  |  "updated_by": "client"
                  |}""".stripMargin
    keepsEverything[GrantStatus](json)
    assertEquals(JsonDocument.read[GrantStatus](json).map(_.updatedBy), Right(Some(GrantUpdater.Client)))
  }

  test("the grant_id is in the token response, and the metadata says what a server supports") {
    keepsEverything[TokenResponse](
      """{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"example","grant_id":"TSdqirmAxDa0_-DB_1bASQ"}"""
    )
    keepsEverything[AuthorizationServerMetadata](
      """|{
         |  "issuer": "https://as.example.com",
         |  "response_types_supported": ["code"],
         |  "grant_management_actions_supported": ["query", "revoke", "merge", "replace", "create"],
         |  "grant_management_endpoint": "https://as.example.com/grants",
         |  "grant_management_action_required": false
         |}""".stripMargin
    )
  }
}
