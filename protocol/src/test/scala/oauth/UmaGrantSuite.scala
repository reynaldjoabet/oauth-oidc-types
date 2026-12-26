package oauth

import oauth.uma.*
import testkit.TypeSuite

/** What a client sends and gets, with the examples of the User-Managed Access (UMA) 2.0 Grant. */
class UmaGrantSuite extends TypeSuite {
  private val grantType = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Auma-ticket"

  test("the credentials do not print their value") {
    hidesItsValue(ClaimToken.either("a"), PersistedClaimsToken.either("a"))
  }

  test("the token request (Grant section 3.3.1)") {
    keepsForm[TokenRequest](s"""$grantType&ticket=016f84e8-f9b9-11e0-bd6f-0021cc6004de&claim_token=eyj0
      &claim_token_format=http%3A%2F%2Fopenid.net%2Fspecs%2Fopenid-connect-core-1_0.html%23IDToken
      &pct=c2F2ZWRjb25zZW50&rpt=sbjsbhs(%2FSSJHBSUSSJHVhjsgvhsgvshgsv&scope=read""")
    refusesForm[TokenRequest](grantType, "ticket: Is missing")
    refusesForm[TokenRequest](s"$grantType&ticket=a&claim_token=b", "claim_token_format: Is missing")
    refusesForm[TokenRequest](s"$grantType&ticket=a&claim_token_format=b", "claim_token: Is missing")
  }

  test("asking the user for claims (Grant sections 3.3.2 and 3.3.3)") {
    keepsForm[ClaimsInteractionRequest]("""client_id=some_client_id&ticket=016f84e8-f9b9-11e0-bd6f-0021cc6004de
      &claims_redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fredirect_claims&state=abc""")
    keepsForm[ClaimsInteractionResponse]("ticket=cHJpdmFjeSBpcyBjb250ZXh0LCBjb250cm9s&state=abc")
    keepsForm[ClaimsInteractionResponse]("error=access_denied&state=abc")
    refusesForm[ClaimsInteractionResponse]("state=abc", "ticket: Is missing")
  }
}
