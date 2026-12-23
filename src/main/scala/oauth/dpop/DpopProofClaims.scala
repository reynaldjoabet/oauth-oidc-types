package oauth.dpop

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.jose.*
import oauth.JsonCodecs.given

/** The claims of a DPoP proof (RFC 9449 section 4.2). Its `typ` header is [[oauth.jose.JwtType.DpopProof]].
  *
  * @param jti
  *   names this proof, so that a server can refuse to take it twice
  * @param ath
  *   required with an access token
  * @param nonce
  *   required when the server asked for one
  */
final case class DpopProofClaims(
    jti: JwtId,
    htm: HttpMethod,
    htu: HttpTargetUri,
    iat: Instant,
    ath: Option[AccessTokenHash] = None,
    nonce: Option[DpopNonce] = None
) derives CanEqual

object DpopProofClaims {
  given JsonValueCodec[DpopProofClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
