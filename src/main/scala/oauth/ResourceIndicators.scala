package oauth

import io.github.iltotore.iron.*

// RFC 8707, Resource Indicators for OAuth 2.0.

/** A `resource`: an absolute URI without a fragment (section 2). */
type ResourceUri = ResourceUri.T
object ResourceUri extends RefinedSubtype[String, AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived
}
