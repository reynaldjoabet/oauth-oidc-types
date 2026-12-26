package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

/** The ticket that an API gives to the client (UMA 2.0 Federated Authorization section 4.2). */
final case class PermissionResponse(ticket: PermissionTicket) derives CanEqual

object PermissionResponse {
  given JsonValueCodec[PermissionResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
