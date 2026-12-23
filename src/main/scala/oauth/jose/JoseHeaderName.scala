package oauth.jose

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

/** The name of a header parameter of a JWT, signed or encrypted (RFC 7515 section 4, RFC 7516 section 4). The constants
  * are all names in the registry of IANA, read on 2026-12-23.
  */
type JoseHeaderName = JoseHeaderName.T
object JoseHeaderName extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7515
  val Alg: JoseHeaderName     = JoseHeaderName("alg")
  val Jku: JoseHeaderName     = JoseHeaderName("jku")
  val Jwk: JoseHeaderName     = JoseHeaderName("jwk")
  val Kid: JoseHeaderName     = JoseHeaderName("kid")
  val X5u: JoseHeaderName     = JoseHeaderName("x5u")
  val X5c: JoseHeaderName     = JoseHeaderName("x5c")
  val X5t: JoseHeaderName     = JoseHeaderName("x5t")
  val X5tS256: JoseHeaderName = JoseHeaderName("x5t#S256")
  val Typ: JoseHeaderName     = JoseHeaderName("typ")
  val Cty: JoseHeaderName     = JoseHeaderName("cty")
  val Crit: JoseHeaderName    = JoseHeaderName("crit")
  // RFC 7516
  val Enc: JoseHeaderName = JoseHeaderName("enc")
  val Zip: JoseHeaderName = JoseHeaderName("zip")
  // RFC 7518
  val Epk: JoseHeaderName = JoseHeaderName("epk")
  val Apu: JoseHeaderName = JoseHeaderName("apu")
  val Apv: JoseHeaderName = JoseHeaderName("apv")
  val Iv: JoseHeaderName  = JoseHeaderName("iv")
  val Tag: JoseHeaderName = JoseHeaderName("tag")
  val P2s: JoseHeaderName = JoseHeaderName("p2s")
  val P2c: JoseHeaderName = JoseHeaderName("p2c")
  // RFC 7519
  val Iss: JoseHeaderName = JoseHeaderName("iss")
  val Sub: JoseHeaderName = JoseHeaderName("sub")
  val Aud: JoseHeaderName = JoseHeaderName("aud")
  // RFC 7797
  val B64: JoseHeaderName = JoseHeaderName("b64")
  // RFC 8225
  val Ppt: JoseHeaderName = JoseHeaderName("ppt")
  // RFC 8555
  val Url: JoseHeaderName   = JoseHeaderName("url")
  val Nonce: JoseHeaderName = JoseHeaderName("nonce")
  // RFC 9321
  val Svt: JoseHeaderName = JoseHeaderName("svt")
  // IHE Document Digital Signature
  val IheSsid: JoseHeaderName = JoseHeaderName("iheSSId")
  // OpenID for Verifiable Presentations 1.0
  val Jwt: JoseHeaderName = JoseHeaderName("jwt")
  // RFC 6749
  val ClientId: JoseHeaderName = JoseHeaderName("client_id")
  // OpenID Federation 1.0
  val TrustChain: JoseHeaderName     = JoseHeaderName("trust_chain")
  val PeerTrustChain: JoseHeaderName = JoseHeaderName("peer_trust_chain")
  // OpenID for Verifiable Credential Issuance 1.0 (not registered)
  val KeyAttestation: JoseHeaderName = JoseHeaderName("key_attestation")
  // Use of HPKE with JOSE, approved as an RFC
  val Ek: JoseHeaderName    = JoseHeaderName("ek")
  val PskId: JoseHeaderName = JoseHeaderName("psk_id")
}
