package oidc.jarm

import oauth.*
import oidc.*

// JWT Secured Authorization Response Mode for OAuth 2.0 (JARM).

/** An authorization response that is one JWT (section 2.3), for a [[oauth.ResponseMode]] such as `query.jwt`. */
final case class JwtAuthorizationResponse(response: AuthorizationResponseJwt) derives CanEqual

object JwtAuthorizationResponse {
  given FormCodec[JwtAuthorizationResponse] = FormCodec.derived
}
