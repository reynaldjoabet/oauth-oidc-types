package oidc

import oauth.ScopeToken

/** The scopes that OpenID Connect Core 1.0 defines. They are ordinary [[oauth.ScopeToken]]s. */
object OidcScope {
  // Section 3.1.2.1: without it, a request is not an OpenID Connect request
  val OpenId: ScopeToken = ScopeToken("openid")
  // Section 5.4: claims about the person
  val Profile: ScopeToken = ScopeToken("profile")
  val Email: ScopeToken   = ScopeToken("email")
  val Address: ScopeToken = ScopeToken("address")
  val Phone: ScopeToken   = ScopeToken("phone")
  // Section 11: a refresh token that works while the user is away
  val OfflineAccess: ScopeToken = ScopeToken("offline_access")
}
