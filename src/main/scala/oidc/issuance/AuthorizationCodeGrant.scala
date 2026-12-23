package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** An offer in which the user signs in (section 4.1.1).
  *
  * @param issuerState
  *   goes into the authorization request
  * @param authorizationServer
  *   which one to use, if the issuer has several
  */
final case class AuthorizationCodeGrant(
    issuerState: Option[IssuerState] = None,
    authorizationServer: Option[Issuer] = None
) derives CanEqual

object AuthorizationCodeGrant {
  given JsonValueCodec[AuthorizationCodeGrant] = JsonCodecMaker.make(JsonCodecs.config)
}
