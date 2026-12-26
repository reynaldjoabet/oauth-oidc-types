package oidc

import testkit.TypeSuite
import oidc.ciba.*
import oidc.logout.*
import oidc.nativesso.*

class OidcTypesSuite extends TypeSuite {

  rule("IdToken", IdToken.either)("a.b.c", "a.b.c.d.e", "a..c.d.e")(
    "",
    "a",
    "a.b",
    "a.b.",
    "a..c",
    "a.b.c.d",
    "a.b.c.d.",
    "a.b.c.d.e.f"
  )
  rule("Nonce", Nonce.either)("n-0S6_WzA2Mj", "\u00e9 b")("")
  rule("Acr", oauth.Acr.either)("0", "urn:mace:incommon:iap:silver")("", "a b", "a\n")
  rule("SessionId", SessionId.either)("08a5019c-17e1-4977-8f42-65a12843ea02")("", "\u00e9", "a\nb")

  rule("names and phone numbers", GivenName.either, FamilyName.either, MiddleName.either, PhoneNumber.either)(
    "O",
    "Jos\u00e9 Mar\u00eda",
    "+1 (425) 555-1212"
  )("")

  rule("Email", Email.either)(
    "janedoe@example.com",
    "a+b.c@mail.example.co.uk",
    "a@localhost",
    "\"two words\"@example.com",
    "\"a\\\"b\"@example.com",
    "a@[192.0.2.1]"
  )("", "a", "a@", "@b", "a@@b", "a@b@c", ".a@b", "a.@b", "a..b@c", "a b@c", "a@b.c\n", "a@b.", "\"a@b", "a@[b")

  test("a long e-mail address does not overflow the stack") {
    assert(Email.either("a." * 1_000_000 + "a@example.com").isLeft)
    assert(Email.either("\"" + "a" * 2_000_000 + "\"@example.com").isLeft)
  }

  test("values have a longest length") {
    def longest(max: Int, checks: Check*)(text: Int => String): Unit =
      checks.foreach { check =>
        assert(check(text(max)).isRight)
        assert(check(text(max + 1)).left.exists(_.contains(s"maximum length of $max")))
      }
    longest(255, LoginHint.either, GivenName.either, FamilyName.either, PreferredUsername.either)("a" * _)
    longest(255, Email.either)(length => "a" * (length - 12) + "@example.com")
    longest(100, BindingMessage.either)("a" * _)
    longest(4000, Nonce.either, CibaUserCode.either, AuthenticationRequestId.either)("a" * _)
    longest(51200, IdToken.either, LogoutToken.either)(length => "a.b." + "c" * (length - 4))
  }

  rule("Birthdate", Birthdate.either)("1990-12-31", "0000-02-29", "1990")(
    "",
    "90",
    "1990-12",
    "1990-13-01",
    "1990-00-01",
    "1990-01-32",
    "1990-1-1",
    "1990-01-01T00:00"
  )

  test("OpenID Connect error codes are OAuth error codes") {
    val code: oauth.ErrorCode = OidcErrorCode.LoginRequired
    assertEquals(code: String, "login_required")
  }

  test("literals are checked while compiling") {
    assertEquals(Birthdate("1990"): String, "1990")
    assert(compileErrors("Email(\"nobody\")").contains("e-mail address"))
    assert(compileErrors("Birthdate(\"31.12.1990\")").contains("YYYY"))
  }

  test("an ID token does not print its value")(hidesItsValue(IdToken.either("s3cr3t.a.b")))

  rule("SubjectIdentifier", SubjectIdentifier.either)("24400320", "a" * 255)("", "a" * 256, "caf\u00e9")
  rule("SessionState", SessionState.either)("abc.def")("", "a b")
  rule("Locale", Locale.either)("en-US", "en_US", "fr")("", "en US", "en-")
  rule("AuthenticationRequestId", AuthenticationRequestId.either)("1c266114-a1be-4252-8ad1-04986c5b9ac1")(
    "",
    "a+b",
    "a b"
  )
  rule("ClientNotificationToken", ClientNotificationToken.either)("8d67dc78-7faa-4d41", "a+/~==", "a" * 1024)(
    "",
    "a" * 1025,
    "a=b",
    "a b"
  )
  rule("LogoutToken", LogoutToken.either)("a.b.c", "a..c.d.e")("a.b.", "a")

  rule("DeviceSecret", DeviceSecret.either)("casdfgarfgasdfg", "a..c.d.e")("", "a\nb", "caf\u00e9")
  rule("DeviceSecretHash", DeviceSecretHash.either)("77QmUPtjPfzWtF2AnpK9RQ", "any text")("")

  test("the other credentials do not print their value") {
    hidesItsValue(
      DeviceSecret.either("s3cr3t"),
      LogoutToken.either("s3cr3t.a.b"),
      AuthenticationRequestId.either("s3cr3t"),
      ClientNotificationToken.either("s3cr3t"),
      CibaUserCode.either("s3cr3t")
    )
  }
}
