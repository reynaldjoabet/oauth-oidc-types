package oauth.dpop

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP). `jkt` is a [[oauth.jose.JwkThumbprint]].

/** The nonce a server asks to have in the next proof, in the `DPoP-Nonce` header (section 8.1). */
type DpopNonce = DpopNonce.T
object DpopNonce extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `ath`: the SHA-256 hash of the access token sent along with the proof (section 4.2). */
type AccessTokenHash = AccessTokenHash.T
object AccessTokenHash extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `htm`: the method of the request (section 4.2), a `token` of RFC 9110 section 5.6.2. Case-sensitive. */
type HttpMethod = HttpMethod.T
object HttpMethod
    extends RefinedSubtype[String, DescribedAs[CompiledMatch[
      "[A-Za-z0-9!#$%&'*+.^_`|~-]+"
    ], "Should be an HTTP method"]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 9110 section 9.1. Others can be registered, so any well-formed name is accepted
  val Get: HttpMethod     = HttpMethod("GET")
  val Head: HttpMethod    = HttpMethod("HEAD")
  val Post: HttpMethod    = HttpMethod("POST")
  val Put: HttpMethod     = HttpMethod("PUT")
  val Delete: HttpMethod  = HttpMethod("DELETE")
  val Connect: HttpMethod = HttpMethod("CONNECT")
  val Options: HttpMethod = HttpMethod("OPTIONS")
  val Trace: HttpMethod   = HttpMethod("TRACE")
  // RFC 5789
  val Patch: HttpMethod = HttpMethod("PATCH")
}

/** An `htu`: the URL of the request without query and fragment (section 4.2). */
type HttpTargetUri = HttpTargetUri.T
object HttpTargetUri extends RefinedSubtype[String, HttpTargetText] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

/** A DPoP proof. Where the limit comes from is in `oauth/package.scala`. */
type ProofText = MaxLength[4000] & CompactJws

/** An http or https URL with a host, and no query or fragment. */
type HttpTargetText =
  DescribedAs[
    CompiledMatch["(?i)https?://(?![/:@])(?:[a-z0-9._~:/@!$&'()*+,;=\\[\\]-]++|%[0-9a-f]{2})++"],
    "Should be an http or https URL with a host and no query or fragment"
  ]
