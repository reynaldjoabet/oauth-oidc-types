package oauth

import io.github.iltotore.iron.*

// RFC 9101, The OAuth 2.0 Authorization Framework: JWT-Secured Authorization Request (JAR).

/** A `request`: the parameters of an authorization request in a signed or encrypted JWT (section 2.1). */
type RequestObject = RequestObject.T
object RequestObject extends RefinedSubtype[String, CompactJwt] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `request_uri` (section 5.2): where the parameters of an authorization request are. A pushed one (RFC 9126) can be
  * used by whoever has it and the client id, so it hides its value. It may have a fragment.
  */
final class RequestUri private (value: String :| UriText) extends Credential[UriText](value)
object RequestUri extends CredentialCompanion[RequestUri, UriText](new RequestUri(_)) {
  private[oauth] def of(reference: RequestUriReference): RequestUri =
    new RequestUri((RequestUriReference.Prefix + reference.value).assume[UriText])
}
