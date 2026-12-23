package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

/** A `response_type`: at least one name. Their order does not matter: `code id_token` is the same as `id_token code`
  * (RFC 6749 section 3.1.1).
  */
final case class ResponseType private (names: Set[ResponseName]) derives CanEqual {

  /** The names separated by spaces, in alphabetical order, which is also the order in which IANA lists them. */
  def render: String = names.toList.sorted[String].mkString(" ")
}

object ResponseType {
  def apply(first: ResponseName, others: ResponseName*): ResponseType = new ResponseType(others.toSet + first)

  val Code: ResponseType = ResponseType(ResponseName.Code)

  def either(value: String): Either[String, ResponseType] =
    SpaceSeparated.parse(value)(ResponseName.either).map(names => new ResponseType(names.toSet))

  given JsonValueCodec[ResponseType] = JsonCodecs.text(either)(_.render)
}
