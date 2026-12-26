package oauth.challenge

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// The `WWW-Authenticate` header, with which an API says why it refuses a request and what it needs (RFC 9110 section
// 11.6.1). WwwAuthenticate reads and writes it. A header has one Challenge or several, for example for Bearer and DPoP.
//
// RFC 6750 defines the parameters, and others add to them: RFC 9449 (DPoP), RFC 9470 (how the user signed in), RFC 9728
// (the metadata of the API) and User-Managed Access (UMA) 2.0.

/** The name of a scheme of HTTP authentication (RFC 9110 section 11.1). */
type AuthScheme = AuthScheme.T
object AuthScheme extends RefinedSubtype[String, HttpToken] {
  given CanEqual[T, T] = CanEqual.derived

  /** RFC 6750 section 3. */
  val Bearer: AuthScheme = AuthScheme("Bearer")

  /** RFC 9449 section 7.1. */
  val DPoP: AuthScheme = AuthScheme("DPoP")

  /** User-Managed Access (UMA) 2.0 Grant section 3.2.1. */
  val Uma: AuthScheme = AuthScheme("UMA")

  extension (scheme: AuthScheme) {

    /** Whether both are the same scheme. Upper and lower case do not matter (RFC 9110 section 11.1). */
    def sameAs(other: AuthScheme): Boolean = scheme.equalsIgnoreCase(other)
  }
}

/** A `realm`: which part of the server the challenge is about (RFC 9110 section 11.5). The RFC allows other characters
  * as well; printable ASCII is our own rule.
  */
type Realm = Realm.T
object Realm extends RefinedSubtype[String, VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

/** A `token` of RFC 9110 section 5.6.2. */
type HttpToken =
  DescribedAs[CompiledMatch[
    "[A-Za-z0-9!#$%&'*+.^_`|~-]+"
  ], "Should be letters, digits or !#$%&'*+-.^_`|~, and not empty"]
