package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import JsonCodecs.given
import java.time.Instant

// The claims of the JWTs that OAuth defines.

/** The claims of an access token that is a JWT (RFC 9068 section 2.2). Its `typ` header is
  * [[AccessTokenClaims.TokenHeaderType]].
  */
final case class AccessTokenClaims(
    iss: Issuer,
    exp: Instant,
    aud: Audience,
    sub: Subject,
    clientId: ClientId,
    iat: Instant,
    jti: JwtId,
    scope: Option[Scope] = None,
    authTime: Option[Instant] = None,
    acr: Option[Acr] = None,
    amr: Option[List[Amr]] = None,
    cnf: Option[Confirmation] = None,
    act: Option[Actor] = None,
    authorizationDetails: Option[List[AuthorizationDetail]] = None
) derives CanEqual

object AccessTokenClaims {
  given JsonValueCodec[AccessTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)

  val TokenHeaderType: String = "at+jwt"
}

/** The claims of a JWT that authenticates a client or is an authorization grant (RFC 7523 section 3). For client
  * authentication, `iss` and `sub` are both the client id.
  */
final case class AssertionClaims(
    iss: TokenIssuer,
    sub: Subject,
    aud: Audience,
    exp: Instant,
    nbf: Option[Instant] = None,
    iat: Option[Instant] = None,
    jti: Option[JwtId] = None
) derives CanEqual

object AssertionClaims {
  given JsonValueCodec[AssertionClaims] = JsonCodecMaker.make(JsonCodecs.config)
}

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
