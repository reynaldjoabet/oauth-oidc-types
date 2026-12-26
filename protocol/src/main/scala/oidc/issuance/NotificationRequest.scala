package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** What a wallet sends to the notification endpoint (section 11.1).
  *
  * @param eventDescription
  *   for the developer of the issuer. The same characters as an `error_description`
  */
final case class NotificationRequest(
    notificationId: NotificationId,
    event: NotificationEvent,
    eventDescription: Option[ErrorDescription] = None
) derives CanEqual

object NotificationRequest {
  given JsonValueCodec[NotificationRequest] = JsonCodecMaker.make(JsonCodecs.config)
}
