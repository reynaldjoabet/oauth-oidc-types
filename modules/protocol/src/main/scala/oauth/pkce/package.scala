package oauth.pkce

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// RFC 7636, Proof Key for Code Exchange (PKCE).

/** A `code_challenge` (section 4.2), made from a [[CodeVerifier]]. */
type CodeChallenge = CodeChallenge.T
object CodeChallenge extends RefinedSubtype[String, PkceText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `code_challenge_method` (section 4.2). IANA keeps the list. */
type CodeChallengeMethod = CodeChallengeMethod.T
object CodeChallengeMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The challenge is the SHA-256 hash of the verifier. */
  val S256: CodeChallengeMethod = CodeChallengeMethod("S256")

  /** The challenge is the verifier itself, so whoever sees the request can use a stolen code. Section 7.2 says that new
    * implementations should not use it. It is also what a request without a method means (section 4.3).
    */
  val Plain: CodeChallengeMethod = CodeChallengeMethod("plain")
}

// --- Rules ---

/** `43*128unreserved` (RFC 7636 sections 4.1 and 4.2). */
type PkceText =
  DescribedAs[CompiledMatch["[A-Za-z0-9._~-]{43,128}"], "Should be 43 to 128 letters, digits, '-', '.', '_' or '~'"]
