package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*
import oauth.jose.ClaimName
import oidc.ClaimRequest

/** How verified claims are asked for (Identity Assurance section 5.3), in an [[oidc.ClaimsRequest]].
  *
  * @param verification
  *   the parts of the [[Verification]] to return, and what they must be. Each one is `null`, or has a `value` or
  *   `values`. It has at least a `trust_framework`
  * @param claims
  *   the claims to return
  */
final case class VerifiedClaimsRequest(verification: JsonObject, claims: Map[ClaimName, ClaimRequest]) derives CanEqual

object VerifiedClaimsRequest {
  private given JsonKeyCodec[ClaimName] = JsonCodecs.key(ClaimName.either)

  given JsonValueCodec[VerifiedClaimsRequest] = JsonCodecMaker.make(JsonCodecs.config)
}
