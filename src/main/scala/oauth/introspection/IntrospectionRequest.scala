package oauth.introspection

import oauth.*

// RFC 7662, OAuth 2.0 Token Introspection.

/** Asks the server about a token (section 2.1). The answer is an [[IntrospectionResponse]], or a JWT with
  * [[IntrospectionTokenClaims]]. The API that asks has to prove who it is, with [[oauth.ClientAuthentication]] or an
  * access token of its own.
  */
final case class IntrospectionRequest(token: SecurityToken, tokenTypeHint: Option[TokenTypeHint] = None)
    derives CanEqual

object IntrospectionRequest {
  given FormCodec[IntrospectionRequest] = FormCodec.derived
}
