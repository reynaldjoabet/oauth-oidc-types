package oauth.metadata

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// RFC 9728, OAuth 2.0 Protected Resource Metadata.

/** How a bearer token can be sent to an API: one of the `bearer_methods_supported` (section 2). */
type BearerMethod = BearerMethod.T
object BearerMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** In the `Authorization` header (RFC 6750 section 2.1). */
  val Header: BearerMethod = BearerMethod("header")

  /** In a form in the body (RFC 6750 section 2.2). */
  val Body: BearerMethod = BearerMethod("body")

  /** In the URL (RFC 6750 section 2.3), which ends up in logs. */
  val Query: BearerMethod = BearerMethod("query")
}
