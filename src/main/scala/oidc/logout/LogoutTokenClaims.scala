package oidc.logout

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.jose.*
import oidc.*
import oauth.JsonCodecs.given

// OpenID Connect Back-Channel Logout 1.0.

/** The claims of a logout token (Back-Channel Logout section 2.4). It needs a `sub`, a `sid` or both, and must not have
  * a `nonce`: [[LogoutTokenClaims.check]] checks the rules that concern more than one claim. Its `typ` header should be
  * [[oauth.jose.JwtType.LogoutToken]].
  */
final case class LogoutTokenClaims(
    iss: Issuer,
    aud: Audience,
    iat: Instant,
    exp: Instant,
    jti: JwtId,
    events: Map[String, JsonObject],
    sub: Option[SubjectIdentifier] = None,
    sid: Option[SessionId] = None,
    nonce: Option[Nonce] = None
) derives CanEqual

object LogoutTokenClaims {
  given JsonValueCodec[LogoutTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)

  /** The member that `events` must have. */
  inline val LogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

  /** What makes these claims no logout token, if anything. The signature, times, issuer and audience are not checked.
    */
  def check(claims: LogoutTokenClaims): Either[String, LogoutTokenClaims] =
    if (!claims.events.contains(LogoutEvent)) Left(s"events should contain $LogoutEvent")
    else if (claims.sub.isEmpty && claims.sid.isEmpty) Left("Should have a sub, a sid or both")
    else if (claims.nonce.nonEmpty) Left("Should not have a nonce")
    else Right(claims)
}
