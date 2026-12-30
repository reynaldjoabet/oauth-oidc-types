package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

// OpenID Connect Core 1.0.

/** An `id_token` next to the members of an OAuth token response (section 3.1.3.3). */
final case class OpenIdTokenResponse(oauthResponse: TokenResponse, idToken: IdToken) derives CanEqual

object OpenIdTokenResponse {
  private final case class IdTokenOnly(idToken: IdToken)
  private given JsonValueCodec[IdTokenOnly] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[OpenIdTokenResponse] =
    JsonCodecs.merged[TokenResponse, IdTokenOnly, OpenIdTokenResponse]((response, idTokenFields) =>
      OpenIdTokenResponse(response, idTokenFields.idToken)
    )(response => (response.oauthResponse, IdTokenOnly(response.idToken)))
}
