package oauth

import io.github.iltotore.iron.*

// The URLs that several specifications use.

/** An https URL with a host and no fragment, such as an endpoint or a `jwks_uri`. */
type HttpsUrl = HttpsUrl.T
object HttpsUrl extends RefinedSubtype[String, HttpsText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The address of a page or a picture for people: http or https, with an optional fragment. */
type WebUrl = WebUrl.T
object WebUrl extends RefinedSubtype[String, WebText] {
  given CanEqual[T, T] = CanEqual.derived
}
