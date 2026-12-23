package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

// OpenID Connect Core 1.0.

/** The claims of an ID token (sections 2 and 3.3.2.11). Claims about the person are read separately, as
  * [[StandardClaims]].
  */
final case class IdTokenClaims(
    iss: Issuer,
    sub: SubjectIdentifier,
    aud: Audience,
    exp: Instant,
    iat: Instant,
    authTime: Option[Instant] = None,
    // Required if the request had one, and must be the same
    nonce: Option[Nonce] = None,
    acr: Option[Acr] = None,
    amr: Option[List[Amr]] = None,
    azp: Option[ClientId] = None,
    atHash: Option[TokenHash] = None,
    cHash: Option[TokenHash] = None,
    // Front-Channel Logout section 3, Back-Channel Logout section 2.1
    sid: Option[SessionId] = None
) derives CanEqual

object IdTokenClaims {
  given JsonValueCodec[IdTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
