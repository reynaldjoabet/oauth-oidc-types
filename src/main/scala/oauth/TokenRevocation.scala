package oauth

import io.github.iltotore.iron.*

// RFC 7009, OAuth 2.0 Token Revocation. RFC 7662 (introspection) uses the hint as well.

/** A `token_type_hint` (section 2.1). A server may ignore it. IANA keeps the list. */
type TokenTypeHint = TokenTypeHint.T
object TokenTypeHint extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val AccessToken: TokenTypeHint  = TokenTypeHint("access_token")
  val RefreshToken: TokenTypeHint = TokenTypeHint("refresh_token")
}
