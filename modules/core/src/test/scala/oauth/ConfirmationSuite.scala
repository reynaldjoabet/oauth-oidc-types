package oauth

import oauth.jose.*
import testkit.TypeSuite

class ConfirmationSuite extends TypeSuite {
  // The examples of RFC 9449 section 6.1 and RFC 8705 section 3.1
  private val jkt     = """"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I""""
  private val x5tS256 = """"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2""""

  private val key         = JwkThumbprint("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
  private val certificate = CertificateThumbprint("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2")

  private def constrains(name: String, cnf: String, expected: SenderConstraint): Unit =
    test(s"Confirmation.senderConstraint: $name") {
      assertEquals(JsonDocument.read[Confirmation](cnf).map(_.senderConstraint), Right(expected))
    }

  constrains("a DPoP key", s"{$jkt}", SenderConstraint.Dpop(key))
  constrains("a client certificate", s"{$x5tS256}", SenderConstraint.Certificate(certificate))
  constrains("both", s"{$jkt, $x5tS256}", SenderConstraint.DpopAndCertificate(key, certificate))
  constrains(
    "a DPoP key next to a kid and an unknown member",
    s"""{$jkt, "kid": "k", "new": 1}""",
    SenderConstraint.Dpop(key)
  )
  constrains("an empty cnf", "{}", SenderConstraint.Other)
  constrains(
    "only members the library does not know",
    """{"new": {"a": 1}}""",
    SenderConstraint.Other
  )
  constrains("only a kid", """{"kid": "k"}""", SenderConstraint.Other)
  constrains("only a jwe", """{"jwe": "a.b.c.d.e"}""", SenderConstraint.Other)
  constrains("only a jku", """{"jku": "https://keys.example.net/pop-keys.json"}""", SenderConstraint.Other)
  constrains("only a jwk", """{"jwk": {"kty": "EC"}}""", SenderConstraint.Other)

  test("Confirmation: the members of RFC 7800 sections 3.3 to 3.5") {
    keepsEverything[Confirmation]("""{"jwe": "eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d"}""")
    keepsEverything[Confirmation]("""{"jku": "https://keys.example.net/pop-keys.json", "kid": "2015-08-28"}""")
    refuses[Confirmation]("""{"jwe": "a.b.c"}""", "encrypted")
    refuses[Confirmation]("""{"jku": "http://keys.example.net/pop-keys.json"}""", "https")
  }

  test("Confirmation: a malformed thumbprint is refused, not read as another constraint") {
    refuses[Confirmation]("""{"jkt": "short"}""", "SHA-256")
    refuses[Confirmation]("""{"x5t#S256": "short"}""", "SHA-256")
    refuses[Confirmation](s"""{$jkt, "x5t#S256": "short"}""", "SHA-256")
  }
}
