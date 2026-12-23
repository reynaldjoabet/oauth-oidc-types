package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** Who signed the metadata of an issuer, and when (section 12.2.3).
  *
  * @param sub
  *   the issuer that the metadata is about
  * @param iss
  *   who signed it
  */
final case class IssuerMetadataSignature(
    sub: Issuer,
    iat: Instant,
    iss: Option[ResourceUri] = None,
    exp: Option[Instant] = None
) derives CanEqual

object IssuerMetadataSignature {
  given JsonValueCodec[IssuerMetadataSignature] = JsonCodecMaker.make(JsonCodecs.config)
}
