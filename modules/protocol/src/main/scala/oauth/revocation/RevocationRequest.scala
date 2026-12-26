package oauth.revocation

import oauth.*

// RFC 7009, OAuth 2.0 Token Revocation.

/** Ends a token (section 2.1). The answer is status 200 without a document, also for a token that the server does not
  * know (section 2.2), or an [[oauth.ErrorResponse]].
  */
final case class RevocationRequest(token: SecurityToken, tokenTypeHint: Option[TokenTypeHint] = None) derives CanEqual

object RevocationRequest {
  given FormCodec[RevocationRequest] = FormCodec.derived
}
