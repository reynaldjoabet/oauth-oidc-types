package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** The claims of a [[CredentialRequestProof]] (appendix F.1). Its `typ` header is
  * [[oauth.jose.JwtType.CredentialRequestProof]], and its header also has the key: as `jwk`, `kid` or `x5c`.
  *
  * @param aud
  *   the issuer of the credential
  * @param iss
  *   the client id. Missing if the wallet got its access token without one
  * @param nonce
  *   required if the issuer has a nonce endpoint
  */
final case class CredentialRequestProofClaims(
    aud: Issuer,
    iat: Instant,
    iss: Option[ClientId] = None,
    nonce: Option[CredentialNonce] = None
) derives CanEqual

object CredentialRequestProofClaims {
  given JsonValueCodec[CredentialRequestProofClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
