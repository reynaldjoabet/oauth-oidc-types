package oauth.registration

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The document at a [[ClientIdUrl]] (OAuth Client ID Metadata Document section 4, a draft): the metadata of a client
  * that did not register. Anyone can read it.
  *
  * It has no client secret, no authentication method that uses one, and not both `jwks` and `jwks_uri` (section 4.1).
  * That there are no private keys in `jwks` is not checked. The members of OpenID Connect, with
  * `token_endpoint_auth_methods_supported`, can be read from the same JSON as an `oidc.OpenIdRegistration`; the rule
  * about methods applies to them as well.
  *
  * @param clientId
  *   must be the URL that the document was fetched from, compared as text
  */
final case class ClientIdMetadataDocument private (clientId: ClientIdUrl, client: ClientMetadata) derives CanEqual

object ClientIdMetadataDocument {

  /** Refuses metadata that such a document must not have. */
  def either(clientId: ClientIdUrl, client: ClientMetadata): Either[String, ClientIdMetadataDocument] =
    if (client.tokenEndpointAuthMethod.exists(_.usesClientSecret))
      Left("Should not have an authentication method with a client secret")
    else if (client.jwks.isDefined && client.jwksUri.isDefined) Left("Should not have both jwks and jwks_uri")
    else Right(new ClientIdMetadataDocument(clientId, client))

  private final case class Own(
      clientId: ClientIdUrl,
      clientSecret: Option[JsonValue] = None,
      clientSecretExpiresAt: Option[JsonValue] = None
  )
  private given JsonValueCodec[Own] = JsonCodecMaker.make(JsonCodecs.config)

  private final case class Members(own: Own, client: ClientMetadata)
  private given JsonValueCodec[Members] = JsonCodecs.merged(Members.apply)(members => (members.own, members.client))

  given JsonValueCodec[ClientIdMetadataDocument] =
    JsonCodecs.checked[Members, ClientIdMetadataDocument] { members =>
      if (members.own.clientSecret.isDefined || members.own.clientSecretExpiresAt.isDefined)
        Left("Should not have a client secret")
      else either(members.own.clientId, members.client)
    }(document => Members(Own(document.clientId), document.client))
}
