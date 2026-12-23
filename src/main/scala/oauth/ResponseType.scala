package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** One name in a `response_type`: a `response-name` (RFC 6749 appendix A.3). */
type ResponseName = ResponseName.T
object ResponseName
    extends RefinedSubtype[String, DescribedAs[Match[
      "[A-Za-z0-9_]+"
    ], "Should be letters, digits or '_', and not empty"]] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 6749 section 3.1.1
  val Code: ResponseName  = ResponseName("code")
  val Token: ResponseName = ResponseName("token")
  // OAuth 2.0 Multiple Response Type Encoding Practices
  val IdToken: ResponseName    = ResponseName("id_token")
  val NoResponse: ResponseName = ResponseName("none")
}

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

/** A `response_mode`: how the authorization response reaches the client. */
type ResponseMode = ResponseMode.T
object ResponseMode extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // OAuth 2.0 Multiple Response Type Encoding Practices section 2.1
  val Query: ResponseMode    = ResponseMode("query")
  val Fragment: ResponseMode = ResponseMode("fragment")
  // OAuth 2.0 Form Post Response Mode
  val FormPost: ResponseMode = ResponseMode("form_post")
  // JWT Secured Authorization Response Mode (JARM) section 2.3
  val Jwt: ResponseMode         = ResponseMode("jwt")
  val QueryJwt: ResponseMode    = ResponseMode("query.jwt")
  val FragmentJwt: ResponseMode = ResponseMode("fragment.jwt")
  val FormPostJwt: ResponseMode = ResponseMode("form_post.jwt")
}
