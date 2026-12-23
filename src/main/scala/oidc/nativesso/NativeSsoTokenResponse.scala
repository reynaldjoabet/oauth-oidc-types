package oidc.nativesso

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*
import oidc.*

/** A token response with Native SSO: that of the first app (section 3.4), or of another app that exchanged the device
  * secret (section 4.4).
  *
  * @param oauthResponse
  *   the members of any token response. After an exchange, its `issuedTokenType` is [[oauth.TokenTypeId.AccessToken]]
  * @param idToken
  *   for the first app, always there when `deviceSecret` is. The server may leave it out after an exchange
  * @param deviceSecret
  *   a new one, which replaces the one the apps share. When it is missing, the old one stays in use
  */
final case class NativeSsoTokenResponse(
    oauthResponse: TokenResponse,
    idToken: Option[IdToken] = None,
    deviceSecret: Option[DeviceSecret] = None
) derives CanEqual

object NativeSsoTokenResponse {
  private final case class Added(idToken: Option[IdToken], deviceSecret: Option[DeviceSecret])
  private given JsonValueCodec[Added] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[NativeSsoTokenResponse] =
    JsonCodecs.merged[TokenResponse, Added, NativeSsoTokenResponse]((response, added) =>
      NativeSsoTokenResponse(response, added.idToken, added.deviceSecret)
    )(response => (response.oauthResponse, Added(response.idToken, response.deviceSecret)))
}
