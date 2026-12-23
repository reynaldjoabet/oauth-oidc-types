package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.jose.*
import oidc.logout.*
import oidc.nativesso.*
import oauth.JsonCodecs.given

// OpenID Connect Core 1.0.

/** The claims of an ID token (sections 2 and 3.3.2.11). Claims about the person are read separately, as
  * [[StandardClaims]].
  *
  * @param aud
  *   contains the client id
  * @param authTime
  *   when the user signed in. Required if the request had a `max_age`
  * @param nonce
  *   the one of the request. Required if it had one, and the client compares them
  * @param acr
  *   how sure the sign-in was. `0` means less than level 1 of ISO/IEC 29115: not enough for anything that is worth
  *   money
  * @param azp
  *   the client that the token was issued to. Only some extensions use it
  * @param atHash
  *   binds the access token to this ID token
  * @param cHash
  *   binds the code to this ID token
  * @param sid
  *   the session, for logout and Native SSO
  * @param dsHash
  *   binds the device secret to this ID token
  */
final case class IdTokenClaims(
    iss: Issuer,
    sub: SubjectIdentifier,
    aud: Audience,
    exp: Instant,
    iat: Instant,
    authTime: Option[Instant] = None,
    nonce: Option[Nonce] = None,
    acr: Option[Acr] = None,
    amr: Option[List[Amr]] = None,
    azp: Option[ClientId] = None,
    atHash: Option[TokenHash] = None,
    cHash: Option[TokenHash] = None,
    // Front-Channel Logout section 3, Back-Channel Logout section 2.1
    sid: Option[SessionId] = None,
    // Native SSO for Mobile Apps section 3.4.1, a draft
    dsHash: Option[DeviceSecretHash] = None
) derives CanEqual

object IdTokenClaims {
  given JsonValueCodec[IdTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)
}
