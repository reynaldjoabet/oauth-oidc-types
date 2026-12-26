package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*
import oauth.JsonCodecs.given

/** The answer of the credential endpoint (section 8.3), and of the deferred credential endpoint (section 9.2). */
enum CredentialResponse derives CanEqual {

  /** @param notificationId
    *   for telling the issuer what became of the credentials
    */
  case Issued(credentials: NonEmptyList[IssuedCredential], notificationId: Option[NotificationId] = None)

  /** Not ready yet. Status 202. The wallet asks the deferred credential endpoint after the interval. */
  case Deferred(transactionId: TransactionId, interval: RetryInterval)
}

object CredentialResponse {
  private final case class Members(
      credentials: Option[NonEmptyList[IssuedCredential]] = None,
      transactionId: Option[TransactionId] = None,
      interval: Option[RetryInterval] = None,
      notificationId: Option[NotificationId] = None
  )
  private given JsonValueCodec[Members] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[CredentialResponse] = JsonCodecs.checked[Members, CredentialResponse] {
    case Members(Some(credentials), None, None, notificationId)   => Right(Issued(credentials, notificationId))
    case Members(None, Some(transactionId), Some(interval), None) => Right(Deferred(transactionId, interval))
    case _ => Left("Should have either credentials, or transaction_id and interval")
  } {
    case Issued(credentials, notificationId) => Members(Some(credentials), notificationId = notificationId)
    case Deferred(transactionId, interval)   => Members(None, Some(transactionId), Some(interval))
  }
}
