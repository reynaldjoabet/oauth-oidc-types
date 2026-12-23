package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given
import java.nio.charset.StandardCharsets.UTF_8

// RFC 9396, OAuth 2.0 Rich Authorization Requests.

/** The `type` of an `authorization_details` entry (section 2), such as `payment_initiation` or a URI. */
type AuthorizationDetailType = AuthorizationDetailType.T
object AuthorizationDetailType extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An entry of `authorization_details` (section 2): its type, and the whole object, whose other members depend on it.
  */
final case class AuthorizationDetail private (detailType: AuthorizationDetailType, content: JsonObject) derives CanEqual

object AuthorizationDetail {
  private final case class TypeOnly(@named("type") detailType: AuthorizationDetailType)
  private given JsonValueCodec[TypeOnly] = JsonCodecMaker.make

  /** Refuses an object without a `type`. */
  def either(content: JsonObject): Either[String, AuthorizationDetail] =
    JsonDocument
      .readNested[TypeOnly](content.json.getBytes(UTF_8))
      .map(found => AuthorizationDetail(found.detailType, content))

  given (using objects: JsonValueCodec[JsonObject]): JsonValueCodec[AuthorizationDetail] =
    new JsonValueCodec[AuthorizationDetail] {
      def nullValue: AuthorizationDetail = null.asInstanceOf[AuthorizationDetail]

      def decodeValue(in: JsonReader, default: AuthorizationDetail): AuthorizationDetail =
        either(objects.decodeValue(in, objects.nullValue)).fold(message => in.decodeError(message), identity)

      def encodeValue(value: AuthorizationDetail, out: JsonWriter): Unit = objects.encodeValue(value.content, out)
    }
}
