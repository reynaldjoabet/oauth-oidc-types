package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

/** A `response_type`: at least one name. Their order does not matter: `code id_token` is the same as `id_token code`
  * (RFC 6749 section 3.1.1).
  */
final case class ResponseType private (names: Set[ResponseName]) derives CanEqual {

  /** The names separated by spaces, in alphabetical order. */
  def render: String = names.toList.sorted[String].mkString(" ")

  /** Whether the response has what this name stands for. */
  def contains(name: ResponseName): Boolean = names.contains(name)

  /** How the response is sent when the request has no `response_mode`: in the query for `code` and `none`, and in the
    * fragment as soon as the authorization endpoint returns a token (OAuth 2.0 Multiple Response Type Encoding
    * Practices, OpenID for Verifiable Presentations section 8). Where it is the fragment, a request must not ask for
    * the query instead.
    *
    * None if there is a name that has no constant in [[ResponseName]], because its specification defines the mode.
    */
  def defaultMode: Option[ResponseMode] =
    if (!names.subsetOf(ResponseType.known)) None
    else if (names.exists(ResponseType.returnsToken.contains)) Some(ResponseMode.Fragment)
    else Some(ResponseMode.Query)

  /** What the `grant_types` of a client must contain so that it can use this response type (OpenID Connect Dynamic
    * Client Registration section 2): `authorization_code` for a code, `implicit` for a token or ID token, and both for
    * a mixture. Nothing is added for `none`, `vp_token`, or a name that has no constant in [[ResponseName]].
    */
  def requiredGrantTypes: Set[GrantType] =
    names.collect {
      case ResponseName.Code                         => GrantType.AuthorizationCode
      case ResponseName.Token | ResponseName.IdToken => GrantType.Implicit
    }
}

object ResponseType {
  def apply(first: ResponseName, others: ResponseName*): ResponseType = new ResponseType(others.toSet + first)

  /** None for the empty set, which is not a response type. */
  def fromSet(names: Set[ResponseName]): Option[ResponseType] = Option.when(names.nonEmpty)(new ResponseType(names))

  private val returnsToken: Set[ResponseName] = Set(ResponseName.Token, ResponseName.IdToken, ResponseName.VpToken)
  private val known: Set[ResponseName]        = returnsToken + ResponseName.Code + ResponseName.NoResponse

  // RFC 6749 section 3.1.1
  val Code: ResponseType  = ResponseType(ResponseName.Code)
  val Token: ResponseType = ResponseType(ResponseName.Token)
  // OAuth 2.0 Multiple Response Type Encoding Practices
  val IdToken: ResponseType          = ResponseType(ResponseName.IdToken)
  val CodeToken: ResponseType        = ResponseType(ResponseName.Code, ResponseName.Token)
  val CodeIdToken: ResponseType      = ResponseType(ResponseName.Code, ResponseName.IdToken)
  val IdTokenToken: ResponseType     = ResponseType(ResponseName.IdToken, ResponseName.Token)
  val CodeIdTokenToken: ResponseType = ResponseType(ResponseName.Code, ResponseName.IdToken, ResponseName.Token)
  val NoResponse: ResponseType       = ResponseType(ResponseName.NoResponse)
  // OpenID for Verifiable Presentations section 8
  val VpToken: ResponseType        = ResponseType(ResponseName.VpToken)
  val VpTokenIdToken: ResponseType = ResponseType(ResponseName.VpToken, ResponseName.IdToken)

  def either(value: String): Either[String, ResponseType] =
    SpaceSeparated.parse(value)(ResponseName.either).map(names => new ResponseType(names.toSet))

  given JsonValueCodec[ResponseType] = JsonCodecs.text(either)(_.render)
  given FormValue[ResponseType]      = FormValue(either)(_.render)
}
