package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import oauth.*

/** An API asks for a ticket on behalf of a client (UMA 2.0 Federated Authorization section 4.1). In JSON it is a list,
  * or one object when there is one. The answer is a [[PermissionResponse]].
  */
final case class PermissionRequest(permissions: NonEmptyList[RequestedPermission]) derives CanEqual

object PermissionRequest {
  private given JsonValueCodec[NonEmptyList[RequestedPermission]] = JsonCodecs.oneOrMore

  given JsonValueCodec[PermissionRequest] =
    JsonCodecs.checked[NonEmptyList[RequestedPermission], PermissionRequest](found => Right(PermissionRequest(found)))(
      _.permissions
    )
}
