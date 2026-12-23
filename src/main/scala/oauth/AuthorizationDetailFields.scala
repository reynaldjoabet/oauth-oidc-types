package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

// RFC 9396, OAuth 2.0 Rich Authorization Requests.

/** The members that many types of [[AuthorizationDetail]] have in common (section 2.2). Together they ask for every
  * combination: each action, at each location, for each kind of data. To ask for less, send several entries.
  *
  * The API behind the type decides which values are allowed, so they are plain text here.
  *
  * @param locations
  *   where the resource or its API is, usually URIs
  * @param actions
  *   what to do there, such as `read`
  * @param datatypes
  *   the kinds of data, such as `contacts`
  * @param identifier
  *   one resource of the API
  * @param privileges
  *   the kinds or levels of privilege
  */
final case class AuthorizationDetailFields(
    locations: Option[List[String]] = None,
    actions: Option[List[String]] = None,
    datatypes: Option[List[String]] = None,
    identifier: Option[String] = None,
    privileges: Option[List[String]] = None
) derives CanEqual

object AuthorizationDetailFields {
  given JsonValueCodec[AuthorizationDetailFields] = JsonCodecMaker.make(JsonCodecs.config)
}
