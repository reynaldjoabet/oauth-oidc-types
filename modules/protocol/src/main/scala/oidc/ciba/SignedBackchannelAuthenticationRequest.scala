package oidc.ciba

import oauth.*
import oauth.jose.SignedJwt

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** A backchannel authentication request whose parameters are the claims of a signed JWT (section 7.1.1). Next to it,
  * the form has at most the [[oauth.ClientAuthentication]]. Parameters of the request that are there as well are
  * refused.
  */
final case class SignedBackchannelAuthenticationRequest(request: SignedJwt) derives CanEqual

object SignedBackchannelAuthenticationRequest {
  given FormCodec[SignedBackchannelAuthenticationRequest] =
    FormCodec.derived[SignedBackchannelAuthenticationRequest].checked { parameters =>
      val parametersOutsideJwt = summon[FormCodec[BackchannelAuthenticationRequest]].names.filter(parameters.contains)
      Either.cond(
        parametersOutsideJwt.isEmpty,
        (),
        s"Should only be in the request: ${parametersOutsideJwt.toList.sorted.mkString(", ")}"
      )
    }
}
