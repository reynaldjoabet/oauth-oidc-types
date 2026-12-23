package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** An `auth_req_id` (section 7.3), with which the client gets the tokens. */
final class AuthenticationRequestId private (value: String :| AuthenticationRequestIdText)
    extends Credential[AuthenticationRequestIdText](value)
object AuthenticationRequestId
    extends CredentialCompanion[AuthenticationRequestId, AuthenticationRequestIdText](new AuthenticationRequestId(_))

/** Letters, digits, `.`, `-` and `_` (section 7.3). */
type AuthenticationRequestIdText =
  DescribedAs[Match["[A-Za-z0-9._-]+"], "Should be letters, digits, '.', '-' or '_', and not empty"]

/** At most 1024 characters of a bearer token (section 7.1). */
type ClientNotificationTokenText =
  DescribedAs[MaxLength[1024] & Token68, "Should be a bearer token of at most 1024 characters"]

/** A `client_notification_token` (section 7.1), with which the server calls the client back. */
final class ClientNotificationToken private (value: String :| ClientNotificationTokenText)
    extends Credential[ClientNotificationTokenText](value)
object ClientNotificationToken
    extends CredentialCompanion[ClientNotificationToken, ClientNotificationTokenText](new ClientNotificationToken(_))

/** A `user_code` (section 7.1): a secret of the user, so that nobody else can send them login requests. */
final class CibaUserCode private (value: String :| NonEmpty) extends Credential[NonEmpty](value)
object CibaUserCode extends CredentialCompanion[CibaUserCode, NonEmpty](new CibaUserCode(_))

/** A `binding_message` (section 7.1), shown on both devices so that the user can see that they belong together. */
type BindingMessage = BindingMessage.T
object BindingMessage extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `backchannel_token_delivery_mode` (section 5). */
type TokenDeliveryMode = TokenDeliveryMode.T
object TokenDeliveryMode extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Poll: TokenDeliveryMode = TokenDeliveryMode("poll")
  val Ping: TokenDeliveryMode = TokenDeliveryMode("ping")
  val Push: TokenDeliveryMode = TokenDeliveryMode("push")
}

/** The answer to a backchannel authentication request (section 7.3). */
final case class BackchannelAuthenticationResponse(
    authReqId: AuthenticationRequestId,
    expiresIn: Seconds,
    // When it is missing, the client waits 5 seconds between requests.
    interval: Option[Seconds] = None
) derives CanEqual

object BackchannelAuthenticationResponse {
  given JsonValueCodec[BackchannelAuthenticationResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
