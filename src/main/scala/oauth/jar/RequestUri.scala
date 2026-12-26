package oauth.jar

import io.github.iltotore.iron.*
import oauth.*
import oauth.par.*

// RFC 9101, The OAuth 2.0 Authorization Framework: JWT-Secured Authorization Request (JAR).

/** A `request_uri` (section 5.2): where the parameters of an authorization request are. A pushed one (RFC 9126) can be
  * used by whoever has it and the client id, so it hides its value. It may have a fragment.
  */
final class RequestUri private (value: String :| RequestUriText) extends Credential[RequestUriText](value)
object RequestUri extends CredentialCompanion[RequestUri, RequestUriText](new RequestUri(_)) {
  private[oauth] def of(reference: RequestUriReference): RequestUri =
    new RequestUri((RequestUriReference.Prefix + reference.value).assume[RequestUriText])
}
