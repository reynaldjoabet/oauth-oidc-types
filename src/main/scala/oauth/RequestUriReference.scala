package oauth

import io.github.iltotore.iron.*

// RFC 9126, OAuth 2.0 Pushed Authorization Requests.

/** The random part of a `request_uri` of the form [[RequestUriReference.Prefix]] + reference (section 2.2). The RFC
  * lets each server choose the format; base64url is our own choice.
  */
final class RequestUriReference private (value: String :| Base64UrlText) extends Credential[Base64UrlText](value)
object RequestUriReference extends CredentialCompanion[RequestUriReference, Base64UrlText](new RequestUriReference(_)) {
  val Prefix: String = "urn:ietf:params:oauth:request_uri:"

  /** The reference in a whole `request_uri`. */
  def fromRequestUri(uri: RequestUri): Either[String, RequestUriReference] =
    if (uri.value.startsWith(Prefix)) either(uri.value.drop(Prefix.length)) else Left(s"Should start with $Prefix")

  extension (reference: RequestUriReference) {

    /** The whole `request_uri`, which cannot fail: the reference has only characters a URI can have. */
    def requestUri: RequestUri = RequestUri.of(reference)
  }
}
