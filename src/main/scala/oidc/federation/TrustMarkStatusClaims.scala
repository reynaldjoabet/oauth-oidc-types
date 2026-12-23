package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given
import oauth.jose.SignedJwt

/** The claims of the answer about the status of a trust mark (section 8.4.2). Its `typ` header is
  * [[oauth.jose.JwtType.TrustMarkStatusResponse]].
  *
  * @param trustMark
  *   the mark that was asked about
  */
final case class TrustMarkStatusClaims(iss: EntityId, iat: Instant, trustMark: SignedJwt, status: TrustMarkStatus)
    derives CanEqual

object TrustMarkStatusClaims {
  given JsonValueCodec[TrustMarkStatusClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
