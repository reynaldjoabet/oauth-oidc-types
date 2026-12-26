package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import oauth.*

/** The claims of signed metadata (section 12.2.3): one JSON object with both. Its `typ` header is
  * [[oauth.jose.JwtType.CredentialIssuerMetadata]].
  */
final case class SignedIssuerMetadataClaims(signature: IssuerMetadataSignature, metadata: CredentialIssuerMetadata)
    derives CanEqual

object SignedIssuerMetadataClaims {
  given JsonValueCodec[SignedIssuerMetadataClaims] =
    JsonCodecs.merged(SignedIssuerMetadataClaims.apply)(claims => (claims.signature, claims.metadata))
}
