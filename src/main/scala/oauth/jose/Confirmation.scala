package oauth.jose

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** A `cnf` (RFC 7800 section 3.1): the key the holder of a token must prove to have.
  *
  * @param jkt
  *   the DPoP key (RFC 9449 section 6.1)
  * @param x5tS256
  *   the client certificate (RFC 8705 section 3.1)
  * @param jwk
  *   the public key itself (RFC 7800 section 3.2)
  */
final case class Confirmation(
    jkt: Option[JwkThumbprint] = None,
    @named("x5t#S256") x5tS256: Option[CertificateThumbprint] = None,
    jwk: Option[JsonObject] = None,
    kid: Option[KeyId] = None
) derives CanEqual

object Confirmation {
  given JsonValueCodec[Confirmation] = JsonCodecMaker.make(JsonCodecs.config)
}
