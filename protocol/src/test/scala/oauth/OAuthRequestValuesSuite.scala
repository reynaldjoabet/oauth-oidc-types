package oauth

import oauth.device.*
import oauth.jar.*
import oauth.par.*
import oauth.pkce.*
import oauth.registration.*
import testkit.TypeSuite

/** The values that clients and authorization servers send each other. */
class OAuthRequestValuesSuite extends TypeSuite {
  rule("printable ASCII", AuthorizationCode.either, RefreshToken.either)("a", "two words", "~")(
    "",
    "caf\u00e9",
    "a\nb",
    "a\u0000",
    "\u007f"
  )
  rule("Password", Password.either)("p", "correct horse", "p\u00e4ss\ud83d\ude00")("", "a\nb", "a\rb", "a\u0000b")
  rule("PKCE", CodeVerifier.either, CodeChallenge.either)("a" * 43, "A-._~9" * 8, "a" * 128)(
    "a" * 42,
    "a" * 129,
    "a" * 42 + "+"
  )
  rule("RequestUri", RequestUri.either)("https://client.example/r#hash", "urn:ietf:params:oauth:request_uri:abc")(
    "",
    "/r",
    "https://#a",
    "a b:c"
  )
  rule("RequestUriReference", RequestUriReference.either)("ab", "abc", "abcd", "a-_9ab")(
    "",
    "a",
    "abcde",
    "ab==",
    "a+b/",
    "ab\n"
  )
  rule("JWTs", JwtAssertion.either, RequestObject.either)("a.b.c", "a..c.d.e")("a.b.", "a.b.c.d", "a b.c.d")
  rule("ClientRegistrationType and RequestUriMethod", ClientRegistrationType.either, RequestUriMethod.either)("post")(
    "",
    "a b"
  )

  test("a request_uri holds its reference") {
    val uri = RequestUri.either("urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c") // RFC 9126 section 2.2
    assertEquals(uri.flatMap(RequestUriReference.fromRequestUri).map(_.requestUri), uri)
    assert(RequestUri.either("https://as.example/6esc_11").flatMap(RequestUriReference.fromRequestUri).isLeft)
    assert(RequestUri.either(RequestUriReference.Prefix).flatMap(RequestUriReference.fromRequestUri).isLeft)
  }

  test("credentials do not print their value") {
    hidesItsValue(
      AuthorizationCode.either("s3cr3t"),
      RefreshToken.either("s3cr3t"),
      Password.either("s3cr3t"),
      CodeVerifier.either("s3cr3t" * 8),
      RequestUriReference.either("s3cr3t"),
      RequestUri.either("urn:s3cr3t"),
      JwtAssertion.either("s3cr3t.a.b"),
      DeviceCode.either("s3cr3t"),
      UserCode.either("s3cr3t"),
      VerificationUriComplete.either("https://x.example?s3cr3t"),
      RegistrationAccessToken.either("s3cr3t")
    )
  }

  longest("RequestUri", 512, RequestUri.either)(length => "urn:" + "a" * (length - 4))
  longest("RequestUriReference", 478, RequestUriReference.either)("a" * _)
  longest("secrets", 4000, Password.either, AuthorizationCode.either, DeviceCode.either, UserCode.either)("a" * _)
  longest("tokens", 51200, RefreshToken.either)("a" * _)
  longest("JWTs", 51200, JwtAssertion.either, RequestObject.either)(length => "a.b." + "c" * (length - 4))

  test("the longest reference still makes a valid request_uri") {
    val uri = RequestUriReference.either("a" * 478).map(_.requestUri.value: String)
    assertEquals(uri.map(_.length), Right(512))
    assert(uri.flatMap(RequestUri.either).isRight)
  }
}
