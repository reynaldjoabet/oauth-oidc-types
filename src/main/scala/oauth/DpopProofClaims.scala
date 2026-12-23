package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import JsonCodecs.given

/** The claims of a DPoP proof (RFC 9449 section 4.2). Its `typ` header is [[DpopProofClaims.TokenHeaderType]]. */
final case class DpopProofClaims(
    jti: JwtId,
    htm: HttpMethod,
    htu: HttpTargetUri,
    iat: Instant,
    // With an access token
    ath: Option[AccessTokenHash] = None,
    // When the server asked for one
    nonce: Option[DpopNonce] = None
) derives CanEqual

object DpopProofClaims {
  given JsonValueCodec[DpopProofClaims] = JsonCodecMaker.make(JsonCodecs.config)

  val TokenHeaderType: String = "dpop+jwt"
}
