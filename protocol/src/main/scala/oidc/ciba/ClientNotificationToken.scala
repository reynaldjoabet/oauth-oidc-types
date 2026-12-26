package oidc.ciba

import io.github.iltotore.iron.*
import oauth.*

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** A `client_notification_token` (section 7.1), with which the server calls the client back. */
final class ClientNotificationToken private (value: String :| ClientNotificationTokenText)
    extends Credential[ClientNotificationTokenText](value)
object ClientNotificationToken
    extends CredentialCompanion[ClientNotificationToken, ClientNotificationTokenText](new ClientNotificationToken(_))
