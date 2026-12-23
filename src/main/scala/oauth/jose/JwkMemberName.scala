package oauth.jose

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** The name of a member of a JSON Web Key (RFC 7517 section 4). The constants are all names in the registry of IANA,
  * read on 2026-12-23. `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` and `priv` hold secrets, so a published key must not
  * have them.
  */
type JwkMemberName = JwkMemberName.T
object JwkMemberName extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7517
  val Kty: JwkMemberName     = JwkMemberName("kty")
  val Use: JwkMemberName     = JwkMemberName("use")
  val KeyOps: JwkMemberName  = JwkMemberName("key_ops")
  val Alg: JwkMemberName     = JwkMemberName("alg")
  val Kid: JwkMemberName     = JwkMemberName("kid")
  val X5u: JwkMemberName     = JwkMemberName("x5u")
  val X5c: JwkMemberName     = JwkMemberName("x5c")
  val X5t: JwkMemberName     = JwkMemberName("x5t")
  val X5tS256: JwkMemberName = JwkMemberName("x5t#S256")
  // RFC 7518
  val Crv: JwkMemberName = JwkMemberName("crv")
  val X: JwkMemberName   = JwkMemberName("x")
  val Y: JwkMemberName   = JwkMemberName("y")
  val D: JwkMemberName   = JwkMemberName("d")
  val N: JwkMemberName   = JwkMemberName("n")
  val E: JwkMemberName   = JwkMemberName("e")
  val P: JwkMemberName   = JwkMemberName("p")
  val Q: JwkMemberName   = JwkMemberName("q")
  val Dp: JwkMemberName  = JwkMemberName("dp")
  val Dq: JwkMemberName  = JwkMemberName("dq")
  val Qi: JwkMemberName  = JwkMemberName("qi")
  val Oth: JwkMemberName = JwkMemberName("oth")
  val K: JwkMemberName   = JwkMemberName("k")
  // W3C Web Cryptography API
  val Ext: JwkMemberName = JwkMemberName("ext")
  // OpenID Federation 1.0
  val Iat: JwkMemberName     = JwkMemberName("iat")
  val Nbf: JwkMemberName     = JwkMemberName("nbf")
  val Exp: JwkMemberName     = JwkMemberName("exp")
  val Revoked: JwkMemberName = JwkMemberName("revoked")
  // RFC 9964
  val Pub: JwkMemberName  = JwkMemberName("pub")
  val Priv: JwkMemberName = JwkMemberName("priv")
}
