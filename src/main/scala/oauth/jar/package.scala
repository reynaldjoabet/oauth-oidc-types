package oauth.jar

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// RFC 9101, The OAuth 2.0 Authorization Framework: JWT-Secured Authorization Request (JAR).

/** A `request`: the parameters of an authorization request in a signed or encrypted JWT (section 2.1). */
type RequestObject = RequestObject.T
object RequestObject extends RefinedSubtype[String, JwtText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `request_uri_method` (OpenID for Verifiable Presentations section 5.1). Case-sensitive. */
type RequestUriMethod = RequestUriMethod.T
object RequestUriMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Get: RequestUriMethod  = RequestUriMethod("get")
  val Post: RequestUriMethod = RequestUriMethod("post")
}

// --- Rules ---

/** A `request_uri`. */
type RequestUriText = MaxLength[512] & UriText
