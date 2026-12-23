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

// OAuth Client ID Metadata Document, draft 03. It is not final, so its names can still change.

/** A client id that is the https URL of the client's own metadata (section 3), so the client needs no registration. It
  * has a path other than `/`, and no user, fragment, or `.` or `..` in the path. Compared as text: a server must not
  * change it first. The length is our own rule; the draft sets no limit.
  *
  * Whoever sends a request chooses this URL and the server fetches it, so the server must not follow redirects, nor
  * call addresses inside its own network.
  */
type ClientIdUrl = ClientIdUrl.T
object ClientIdUrl extends RefinedSubtype[String, ClientIdUrlText] {
  given CanEqual[T, T] = CanEqual.derived

  extension (url: ClientIdUrl) {

    /** The same as a [[oauth.ClientId]], whose rule is wider except for its length. */
    def clientId: Option[ClientId] = ClientId.option(url)
  }
}

// OAuth SPIFFE Client Authentication, draft 03. It is not final, so its names can still change.
//
// A client proves who it is with a document that the SPIFFE server of its workload issued:
//
//   spiffe_jwt    a JWT, as client_assertion with ClientAssertionType.JwtSpiffe
//   spiffe_x509   a client certificate (mutual TLS)
//   spiffe_wit    a workload identity token, in the headers of oauth.attestation

/** A SPIFFE ID (SPIFFE-ID section 2): the name of a workload, such as `spiffe://example.org/my-oauth-client`. */
type SpiffeId = SpiffeId.T
object SpiffeId extends RefinedSubtype[String, SpiffeIdText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `spiffe_id` of a client (section 5.1): a SPIFFE ID, or one that ends with a path segment of `*` for all that start
  * in the same way.
  */
type SpiffeIdPattern = SpiffeIdPattern.T
object SpiffeIdPattern extends RefinedSubtype[String, SpiffeIdPatternText] {
  given CanEqual[T, T] = CanEqual.derived

  extension (pattern: SpiffeIdPattern) {

    /** Whether the client may use this SPIFFE ID. `spiffe://example.org/client/` followed by `*` allows
      * `spiffe://example.org/client/123`, and not `spiffe://example.org/client123`.
      */
    def allows(id: SpiffeId): Boolean =
      if (pattern.endsWith("/*")) id.startsWith(pattern.dropRight(1)) else pattern.equals(id)
  }
}

// --- Rules ---

/** The rules of section 3 for a client id that is a URL. */
type ClientIdUrlText =
  MaxLength[2048] &
    DescribedAs[
      Match[
        "(?i)https://(?!/)(?![^/?]*@)(?:[a-z0-9._~:!$&'()*+,;=\\[\\]-]|%[0-9a-f]{2})++(?=/[^?])(?![^?]*/(?:\\.|%2e){1,2}(?:[/?]|$))(?:[a-z0-9._~:/?@!$&'()*+,;=-]|%[0-9a-f]{2})++"
      ],
      "Should be an https URL with a host and a path, and no user, fragment, '.' or '..'"
    ]

/** A trust domain, and a path whose segments are not empty, `.` or `..`. At most 2048 bytes (section 2.3). */
type SpiffeIdText =
  MaxLength[2048] &
    DescribedAs[
      Match["spiffe://[a-z0-9._-]{1,255}(?:/(?!\\.{1,2}(?:/|$))[A-Za-z0-9._-]++)*+"],
      "Should be a SPIFFE ID such as spiffe://example.org/client"
    ]

/** [[SpiffeIdText]], with or without `*` as the last segment. */
type SpiffeIdPatternText =
  MaxLength[2048] &
    DescribedAs[
      Match["spiffe://[a-z0-9._-]{1,255}(?:/(?!\\.{1,2}(?:/|$))[A-Za-z0-9._-]++)*+(?:/\\*)?"],
      "Should be a SPIFFE ID, which may end with /*"
    ]
