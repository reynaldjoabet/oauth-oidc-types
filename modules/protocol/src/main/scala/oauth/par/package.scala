package oauth.par

import io.github.iltotore.iron.constraint.all.*
import oauth.*

// RFC 9126, OAuth 2.0 Pushed Authorization Requests. The request is an oauth.AuthorizationRequest, or an
// oauth.jar.IndirectAuthorizationRequest.ByValue.

// --- Rules ---

/** The random part of a `request_uri`: with its prefix of 34 characters, it still fits in [[oauth.jar.RequestUriText]].
  */
type RequestUriReferenceText = MaxLength[478] & Base64UrlText
