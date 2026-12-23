package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import oauth.*
import oauth.metadata.*

/** What an OpenID provider says about itself at `/.well-known/openid-configuration` (OpenID Connect Discovery section
  * 3): one JSON object with both.
  */
final case class OpenIdProviderMetadata(server: AuthorizationServerMetadata, openId: OpenIdMetadata) derives CanEqual

object OpenIdProviderMetadata {
  given JsonValueCodec[OpenIdProviderMetadata] =
    JsonCodecs.merged(OpenIdProviderMetadata.apply)(metadata => (metadata.server, metadata.openId))
}
