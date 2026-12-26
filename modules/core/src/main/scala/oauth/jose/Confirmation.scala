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
  *   the public key itself (RFC 7800 section 3.2). At most one of `jwk`, `jwe` and `jku` may be there (section 3.1),
  *   which is not checked here
  * @param kid
  *   names the key, for a receiver that can find it (RFC 7800 section 3.4)
  * @param jwe
  *   a secret key, encrypted for the receiver (RFC 7800 section 3.3)
  * @param jku
  *   where the public keys are, one of which is this one (RFC 7800 section 3.5). With several, `kid` says which. Only
  *   https is accepted, which is our own rule: the RFC requires TLS for a GET
  */
final case class Confirmation(
    jkt: Option[JwkThumbprint] = None,
    @named("x5t#S256") x5tS256: Option[CertificateThumbprint] = None,
    jwk: Option[JsonObject] = None,
    kid: Option[KeyId] = None,
    jwe: Option[EncryptedJwk] = None,
    jku: Option[HttpsUrl] = None
) derives CanEqual {

  /** What the holder has to prove, for a `match` that cannot forget a case. Reading a `cnf` skips the members this
    * library does not know (RFC 7800 section 3.1), so one can have no `jkt` and no `x5t#S256` and still not belong to a
    * bearer token. Only a token without any `cnf` names no key.
    */
  def senderConstraint: SenderConstraint = (jkt, x5tS256) match {
    case (Some(key), Some(thumbprint)) => SenderConstraint.DpopAndCertificate(key, thumbprint)
    case (Some(key), None)             => SenderConstraint.Dpop(key)
    case (None, Some(thumbprint))      => SenderConstraint.Certificate(thumbprint)
    case (None, None)                  => SenderConstraint.Other
  }
}

object Confirmation {
  given JsonValueCodec[Confirmation] = JsonCodecMaker.make(JsonCodecs.config)
}
