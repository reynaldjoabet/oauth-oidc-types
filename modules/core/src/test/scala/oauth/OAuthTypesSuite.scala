package oauth

import testkit.TypeSuite
import oauth.jose.*

class OAuthTypesSuite extends TypeSuite {

  rule(
    "printable ASCII",
    ClientId.either,
    State.either,
    ClientSecret.either,
    AccessToken.either
  )("a", "https://client.example", "two words", "~")("", "caf\u00e9", "a\nb", "a\u0000", "\u007f")

  rule("RedirectUri", RedirectUri.either)(
    "https://client.example/cb?x=1",
    "http://127.0.0.1:8080/cb",
    "com.example.app:/cb"
  )("", "/cb", "https://client.example/cb#f", "javascript:alert(1)", "JavaScript:alert(1)", "data:text/html,x")

  rule("ScopeToken", ScopeToken.either)("tickets:read", "!")("", "a b", "a\"b", "a\\b", "\u00e9")
  rule("ErrorCode", ErrorCode.either)("invalid_grant", "a b")("", "a\"b", "a\\b", "a\nb")

  rule("Username", Username.either)("p", "correct horse", "p\u00e4ss\ud83d\ude00")(
    "",
    "a\nb",
    "a\rb",
    "a\u0000b"
  )

  rule("ResourceUri", ResourceUri.either)(
    "https://api.example/v1?a=b",
    "urn:example:api",
    "http://[::1]:8080/",
    "https://api.example/%20"
  )(
    "",
    "/v1",
    "https://api.example/#f",
    "https://api.example/#",
    "a b",
    "a:",
    "1a:b",
    "https:",
    "https:/v1",
    "https:///v1",
    "HTTP://?a",
    "https://api.example/%zz",
    "https://api.example/\u00e9",
    "https://api.example/\n"
  )

  test("a long URI does not overflow the stack") {
    assert(TokenTypeId.either("https://api.example/" + "a%20" * 1_000_000).isRight)
  }

  rule("any text", AuthorizationDetailType.either, ClaimName.either, JwtId.either)(
    "a",
    "https://x.example",
    "\u00e9 b"
  )("")

  rule("base64url", Base64Url.either)("ab", "abc", "abcd", "a-_9ab")(
    "",
    "a",
    "abcde",
    "ab==",
    "a+b/",
    "ab\n"
  )

  test("base64url text can be long") {
    assert(Base64Url.either("a" * 4_000_000).isRight)
    assert(Base64Url.either("a" * 4_000_001).isLeft)
  }

  test("literals are checked while compiling") {
    assertEquals(ErrorCode.InvalidGrant: String, "invalid_grant")
    assertEquals(ResourceUri("https://api.example"): String, "https://api.example")
    assert(compileErrors("ScopeToken(\"two words\")").contains("without spaces"))
    assert(compileErrors("ResourceUri(\"/v1\")").contains("absolute URI"))
    assert(compileErrors("RedirectUri(\"javascript:alert(1)\")").contains("javascript"))
  }

  test("types with the same rule cannot be mixed up") {
    assert(compileErrors("val state: State = ClientId(\"a\")").nonEmpty)
    assert(compileErrors("val clientId: ClientId = \"a\"").nonEmpty)
  }

  test("credentials do not print their value") {
    hidesItsValue(
      ClientSecret.either("s3cr3t"),
      AccessToken.either("s3cr3t")
    )
    assertEquals(AccessToken.either("s3cr3t").map(_.toString), Right("AccessToken([redacted])"))
    assert(!AccessToken.either("s3cr3t\n").toString.contains("s3cr3t"))
  }

  test("credentials are equal by kind and value") {
    assert(AccessToken.either("a") == AccessToken.either("a"))
    assertEquals(AccessToken.either("a").hashCode, AccessToken.either("a").hashCode)
    assert(AccessToken.either("a") != AccessToken.either("b"))
    assert(!AccessToken.either("a").equals(SecurityToken.either("a")))
  }
}
