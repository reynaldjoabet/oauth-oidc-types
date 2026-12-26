package oauth.grants

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// Grant Management for OAuth 2.0, a draft. It is not final, so its names can still change.
//
// A grant is what a user agreed to for one client. The server gives it a name, the grant_id, in the token response
// (oauth.TokenResponse). With that name, the client can
//
// - ask for more in a later authorization request (grant_management_action = merge), or for something else (replace)
// - read it with a GET to the grant management endpoint, which answers with a GrantStatus
// - end it with a DELETE there

/** A `grant_id` (section 5.5): names a grant, and says nothing about the user. The draft calls it a URL safe string;
  * that this means the unreserved characters of RFC 3986, and the length, are our own rules.
  */
type GrantId = GrantId.T
object GrantId
    extends RefinedSubtype[
      String,
      MaxLength[4000] & DescribedAs[CompiledMatch["[A-Za-z0-9._~-]+"], "Should be URL safe text, and not empty"]
    ] {
  given CanEqual[T, T] = CanEqual.derived
}

/** What a client does with a grant: a `grant_management_action` (section 5.2), or one of the
  * `grant_management_actions_supported` (section 7.1), which also has the last two.
  */
type GrantManagementAction = GrantManagementAction.T
object GrantManagementAction extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The server makes a new grant. The request has no `grant_id`. */
  val Create: GrantManagementAction = GrantManagementAction("create")

  /** What the user agrees to now is added to the grant. */
  val Merge: GrantManagementAction = GrantManagementAction("merge")

  /** The grant holds only what the user agrees to now. */
  val Replace: GrantManagementAction = GrantManagementAction("replace")

  /** The client can read its grants. Only in metadata. */
  val Query: GrantManagementAction = GrantManagementAction("query")

  /** The client can revoke its grants. Only in metadata. */
  val Revoke: GrantManagementAction = GrantManagementAction("revoke")
}

/** An `updated_by`: who changed a grant last (section 6.4). */
type GrantUpdater = GrantUpdater.T
object GrantUpdater extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Client: GrantUpdater              = GrantUpdater("client")
  val AuthorizationServer: GrantUpdater = GrantUpdater("authorization_server")
}
