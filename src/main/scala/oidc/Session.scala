package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import io.github.iltotore.iron.constraint.all.*
import oauth.*
import oauth.JsonCodecs.given

// OpenID Connect Session Management 1.0, Front-Channel Logout 1.0 and Back-Channel Logout 1.0.

/** A `sid`, which names a session to the relying party. Its syntax is that of a client id (Front-Channel Logout section
  * 3). It appears in logout URLs, so it is not a credential: having it must give no access.
  */
type SessionId = SessionId.T
object SessionId extends RefinedSubtype[String, VisibleAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `session_state` (Session Management section 3): the state of the login, which a client compares. No spaces. */
type SessionState = SessionState.T
object SessionState
    extends RefinedSubtype[String, DescribedAs[Match["[^ ]+"], "Should not be empty or contain a space"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `logout_token` (Back-Channel Logout section 2.4), signed, or signed and then encrypted. */
final class LogoutToken private (value: String :| CompactJwt) extends Credential[CompactJwt](value)
object LogoutToken extends CredentialCompanion[LogoutToken, CompactJwt](new LogoutToken(_))

/** The claims of a logout token (Back-Channel Logout section 2.4). It needs a `sub`, a `sid` or both, and must not have
  * a `nonce`: [[LogoutTokenClaims.check]] checks the rules that concern more than one claim.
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
  val LogoutEvent: String = "http://schemas.openid.net/event/backchannel-logout"

  /** What makes these claims no logout token, if anything. The signature, times, issuer and audience are not checked.
    */
  def check(claims: LogoutTokenClaims): Either[String, LogoutTokenClaims] =
    if (!claims.events.contains(LogoutEvent)) Left(s"events should contain $LogoutEvent")
    else if (claims.sub.isEmpty && claims.sid.isEmpty) Left("Should have a sub, a sid or both")
    else if (claims.nonce.nonEmpty) Left("Should not have a nonce")
    else Right(claims)
}
