package oauth.uma

import oauth.*

/** Claims that a client sends with its request (UMA 2.0 Grant section 3.3.1). The token and its format only appear
  * together.
  */
final case class PushedClaims(claimToken: ClaimToken, claimTokenFormat: ClaimTokenFormat) derives CanEqual

object PushedClaims {
  given FormCodec[PushedClaims] = FormCodec.derived
}
