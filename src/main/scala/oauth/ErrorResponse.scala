package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given

/** The refusal of a token request, and of the other endpoints that answer like it (RFC 6749 section 5.2). */
final case class ErrorResponse(
    error: ErrorCode,
    errorDescription: Option[ErrorDescription] = None,
    errorUri: Option[ErrorUri] = None
) derives CanEqual

object ErrorResponse {
  given JsonValueCodec[ErrorResponse] = JsonCodecMaker.make(JsonCodecs.config)
}
