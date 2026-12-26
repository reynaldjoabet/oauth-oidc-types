package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.nio.charset.StandardCharsets.UTF_8

// RFC 9396, OAuth 2.0 Rich Authorization Requests.

/** An entry of `authorization_details`, which the RFC calls an "authorization details object" (section 2): its type,
  * and the whole object, whose other members depend on it.
  *
  * {{{
  * AuthorizationDetail(
  *   AuthorizationDetailType("customer_information"),
  *   AuthorizationDetailFields(actions = Some(List("read")), datatypes = Some(List("contacts")))
  * )
  * }}}
  */
final case class AuthorizationDetail private (detailType: AuthorizationDetailType, content: JsonObject)
    derives CanEqual {

  /** The members that many types have in common (section 2.2), or what is wrong with them. A type does not have to use
    * them, or can use a name for something else: then this is a Left, or has nothing to do with the RFC.
    */
  def fields: Either[String, AuthorizationDetailFields] =
    as[AuthorizationDetailFields]

  /** The members that a class of your own describes, or what is wrong with them. Check [[detailType]] first. */
  def as[A: JsonValueCodec]: Either[String, A] = JsonDocument.readNested[A](content.json.getBytes(UTF_8))
}

object AuthorizationDetail {
  private final case class TypeOnly(@named("type") detailType: AuthorizationDetailType)
  private given JsonValueCodec[TypeOnly] = JsonCodecMaker.make

  private final case class TypeAndFields(only: TypeOnly, fields: AuthorizationDetailFields)
  private given JsonValueCodec[TypeAndFields] = JsonCodecs.merged(TypeAndFields.apply)(both => (both.only, both.fields))

  /** An entry with only a type and the common members. For one with members of its own, use [[either]]. */
  def apply(detailType: AuthorizationDetailType, fields: AuthorizationDetailFields): AuthorizationDetail =
    new AuthorizationDetail(detailType, JsonObject.of(TypeAndFields(TypeOnly(detailType), fields)))

  /** An entry with the members of a class, which must not have a `type` itself. */
  def of[A: JsonValueCodec](detailType: AuthorizationDetailType, members: A): AuthorizationDetail = {
    given JsonValueCodec[(TypeOnly, A)] = JsonCodecs.merged[TypeOnly, A, (TypeOnly, A)]((_, _))(identity)
    new AuthorizationDetail(detailType, JsonObject.of((TypeOnly(detailType), members)))
  }

  /** Refuses an object without a `type`. */
  def either(content: JsonObject): Either[String, AuthorizationDetail] =
    JsonDocument
      .readNested[TypeOnly](content.json.getBytes(UTF_8))
      .map(found => new AuthorizationDetail(found.detailType, content))

  /** `authorization_details` in a request. An empty list asks for nothing, and refusing it is our own rule. */
  given FormValue[NonEmptyList[AuthorizationDetail]] = FormValue.json(using JsonCodecs.nonEmptyList)

  given (using objects: JsonValueCodec[JsonObject]): JsonValueCodec[AuthorizationDetail] =
    new JsonValueCodec[AuthorizationDetail] {
      def nullValue: AuthorizationDetail = null.asInstanceOf[AuthorizationDetail]

      def decodeValue(in: JsonReader, default: AuthorizationDetail): AuthorizationDetail =
        either(objects.decodeValue(in, objects.nullValue)).fold(message => in.decodeError(message), identity)

      def encodeValue(value: AuthorizationDetail, out: JsonWriter): Unit = objects.encodeValue(value.content, out)
    }
}
