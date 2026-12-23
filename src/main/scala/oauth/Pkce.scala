package oauth

import io.github.iltotore.iron.*

// RFC 7636, Proof Key for Code Exchange (PKCE).

/** A `code_verifier` (section 4.1). The client keeps it secret until it exchanges the code. */
final class CodeVerifier private (value: String :| PkceText) extends Credential[PkceText](value)
object CodeVerifier extends CredentialCompanion[CodeVerifier, PkceText](new CodeVerifier(_))

/** A `code_challenge` (section 4.2), made from a [[CodeVerifier]]. */
type CodeChallenge = CodeChallenge.T
object CodeChallenge extends RefinedSubtype[String, PkceText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `code_challenge_method` (section 4.2). IANA keeps the list. */
type CodeChallengeMethod = CodeChallengeMethod.T
object CodeChallengeMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val S256: CodeChallengeMethod = CodeChallengeMethod("S256")
  // The challenge is the verifier itself. Only for a client that cannot compute SHA-256 (section 4.2).
  val Plain: CodeChallengeMethod = CodeChallengeMethod("plain")
}
