# What a scope is

A scope says how much access an access token gives. RFC 6749, which defines OAuth 2.0, has no definition in one sentence.
The closest is section 3.3, "Access Token Scope":

> The value of the scope parameter is expressed as a list of space-delimited, case-sensitive strings. The strings are
> defined by the authorization server. [...] each string adds an additional access range to the requested scope.

The client asks for a scope, the user or the server may grant less, and the API checks what the token has. The names are
up to each server, such as `tickets:read` or `invoices:write`. Plain OAuth has no claims about the person at all.

## Scopes that ask for claims

OpenID Connect builds on this and gives a few names a fixed meaning. Core section 5.4 first describes scopes as OAuth
does, as access privileges for an access token, and then adds:

> For OpenID Connect, scopes can be used to request that specific sets of information be made available as Claim Values.

This is still access: `email` means that the token may read the user's e-mail address at the UserInfo endpoint. If no
access token is issued (`response_type=id_token`), the claims are in the ID token instead.

| Scope | What it asks for | Defined by |
|---|---|---|
| `tickets:read` | access to an API | your server |
| `profile`, `email`, `address`, `phone` | claims about the person | Core section 5.4 |
| `openid` | an OpenID Connect login, with an ID token | Core section 3.1.2.1 |
| `offline_access` | a refresh token that works while the user is away | Core section 11 |

`openid` asks for no claims about the person. The ID token has claims of its own, such as `iss`, `sub` and `exp`, whatever
the other scopes are, and `sub` is always in the UserInfo response as well (Core section 5.3.2).

## In this library

One name is a `ScopeToken`, and the whole list is a `Scope`:

```scala
import oauth.*
import oidc.OidcScope

val granted = Scope(OidcScope.OpenId, OidcScope.Email, ScopeToken("tickets:read"))

granted.includes(Scope(ScopeToken("tickets:read"))) // true: what an API checks
OidcScope.claims(granted)                           // email and email_verified
```

`OidcScope.claims` knows only the four scopes of Core section 5.4. For any other it returns nothing, which means that the
scope asks for no claims about the person, and not that it gives no access.
