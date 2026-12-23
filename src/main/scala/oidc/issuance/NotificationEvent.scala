package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import oauth.*

/** What became of the credentials (section 11.1). The specification allows only these three. */
enum NotificationEvent(val value: String) derives CanEqual {

  /** The wallet stored them. */
  case Accepted extends NotificationEvent("credential_accepted")

  /** Something went wrong, and not because of the user. */
  case Failure extends NotificationEvent("credential_failure")

  /** The user did not want them. */
  case Deleted extends NotificationEvent("credential_deleted")
}

object NotificationEvent {
  def either(value: String): Either[String, NotificationEvent] =
    values.find(_.value == value).toRight("Should be credential_accepted, credential_failure or credential_deleted")

  given JsonValueCodec[NotificationEvent] = JsonCodecs.text(either)(_.value)
}
