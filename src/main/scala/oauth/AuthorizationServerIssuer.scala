package oauth

import io.github.iltotore.iron.*

// RFC 8414 section 2 and RFC 9207.

/** The issuer identifier of an authorization server: an https URL without query or fragment. Compared as text,
  * character by character (RFC 9207 section 2.4), so it is kept as it was written.
  */
type Issuer = Issuer.T
object Issuer extends RefinedSubtype[String, IssuerText] {
  given CanEqual[T, T] = CanEqual.derived
}
