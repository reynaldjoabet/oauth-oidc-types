package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import java.nio.charset.StandardCharsets.UTF_8
import oauth.*

/** Claims that were checked, and how (section 5). A response has them in `verified_claims`, once or as a list; see
  * [[IdentityAssuranceClaims]]. They say nothing about a claim of the same name outside of it.
  *
  * @param claims
  *   the claims themselves. Read them with [[claimsAs]]
  */
final case class VerifiedClaims(verification: Verification, claims: JsonObject) derives CanEqual {

  /** The claims that a class describes: `claimsAs[StandardClaims]`, or `claimsAs[IdentityAssuranceClaims]`. */
  def claimsAs[A: JsonValueCodec]: Either[String, A] = JsonDocument.readNested[A](claims.json.getBytes(UTF_8))
}

object VerifiedClaims {
  given JsonValueCodec[VerifiedClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
