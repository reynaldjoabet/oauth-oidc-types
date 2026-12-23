package oauth

import io.github.iltotore.iron.*

// The algorithms of JOSE. IANA keeps the lists, which grow, so any name is accepted and the common ones are constants. That
// a name is accepted here does not make it safe to use: choose the ones your server allows.

/** How a token is signed: `alg` (RFC 7518 section 3.1). */
type JwsAlgorithm = JwsAlgorithm.T
object JwsAlgorithm extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7518 section 3.1: public keys
  val RS256: JwsAlgorithm = JwsAlgorithm("RS256")
  val RS384: JwsAlgorithm = JwsAlgorithm("RS384")
  val RS512: JwsAlgorithm = JwsAlgorithm("RS512")
  val ES256: JwsAlgorithm = JwsAlgorithm("ES256")
  val ES384: JwsAlgorithm = JwsAlgorithm("ES384")
  val ES512: JwsAlgorithm = JwsAlgorithm("ES512")
  val PS256: JwsAlgorithm = JwsAlgorithm("PS256")
  val PS384: JwsAlgorithm = JwsAlgorithm("PS384")
  val PS512: JwsAlgorithm = JwsAlgorithm("PS512")
  // RFC 9864
  val Ed25519: JwsAlgorithm = JwsAlgorithm("Ed25519")
  val Ed448: JwsAlgorithm   = JwsAlgorithm("Ed448")
  // RFC 8037, now deprecated in favour of Ed25519
  val EdDSA: JwsAlgorithm = JwsAlgorithm("EdDSA")
  // RFC 7518 section 3.1: a secret shared by both sides
  val HS256: JwsAlgorithm = JwsAlgorithm("HS256")
  val HS384: JwsAlgorithm = JwsAlgorithm("HS384")
  val HS512: JwsAlgorithm = JwsAlgorithm("HS512")
  // RFC 7518 section 3.6: not signed at all
  val NoSignature: JwsAlgorithm = JwsAlgorithm("none")
}

/** How the key of an encrypted token is encrypted: `alg` (RFC 7518 section 4.1). */
type JweAlgorithm = JweAlgorithm.T
object JweAlgorithm extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived

  val RsaOaep: JweAlgorithm      = JweAlgorithm("RSA-OAEP")
  val RsaOaep256: JweAlgorithm   = JweAlgorithm("RSA-OAEP-256")
  val EcdhEs: JweAlgorithm       = JweAlgorithm("ECDH-ES")
  val EcdhEsA128Kw: JweAlgorithm = JweAlgorithm("ECDH-ES+A128KW")
  val EcdhEsA192Kw: JweAlgorithm = JweAlgorithm("ECDH-ES+A192KW")
  val EcdhEsA256Kw: JweAlgorithm = JweAlgorithm("ECDH-ES+A256KW")
  val A128Kw: JweAlgorithm       = JweAlgorithm("A128KW")
  val A192Kw: JweAlgorithm       = JweAlgorithm("A192KW")
  val A256Kw: JweAlgorithm       = JweAlgorithm("A256KW")
  val Direct: JweAlgorithm       = JweAlgorithm("dir")
}

/** How the content of a token is encrypted: `enc` (RFC 7518 section 5.1). */
type JweEncryption = JweEncryption.T
object JweEncryption extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived

  val A128CbcHs256: JweEncryption = JweEncryption("A128CBC-HS256")
  val A192CbcHs384: JweEncryption = JweEncryption("A192CBC-HS384")
  val A256CbcHs512: JweEncryption = JweEncryption("A256CBC-HS512")
  val A128Gcm: JweEncryption      = JweEncryption("A128GCM")
  val A192Gcm: JweEncryption      = JweEncryption("A192GCM")
  val A256Gcm: JweEncryption      = JweEncryption("A256GCM")
}
