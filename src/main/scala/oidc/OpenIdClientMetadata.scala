package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import oauth.*
import oauth.registration.*

/** What an OpenID Connect client says about itself when it is registered: one JSON object with both. */
final case class OpenIdClientMetadata(client: ClientMetadata, openId: OpenIdRegistration) derives CanEqual

object OpenIdClientMetadata {
  given JsonValueCodec[OpenIdClientMetadata] =
    JsonCodecs.merged(OpenIdClientMetadata.apply)(metadata => (metadata.client, metadata.openId))
}
