package oauth.registration

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// RFC 7591, OAuth 2.0 Dynamic Client Registration Protocol, and RFC 7592, its management protocol.

/** A `software_id` (RFC 7591 section 2), the same for every installation of a client. */
type SoftwareId = SoftwareId.T
object SoftwareId extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `software_version` (RFC 7591 section 2). Only compared for equality. */
type SoftwareVersion = SoftwareVersion.T
object SoftwareVersion extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One of the `contacts` (RFC 7591 section 2): a way to reach those responsible, usually an e-mail address. */
type Contact = Contact.T
object Contact extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One of the `client_registration_types` (OpenID Federation section 5.1.2). */
type ClientRegistrationType = ClientRegistrationType.T
object ClientRegistrationType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The client sends requests without registering first. */
  val Automatic: ClientRegistrationType = ClientRegistrationType("automatic")

  /** The client registers first, with a request of its own. */
  val Explicit: ClientRegistrationType = ClientRegistrationType("explicit")
}
