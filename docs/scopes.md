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

Some servers do list `sub` as the claim of `openid`, such as Duende IdentityServer. That is how those servers are set up,
and not a rule of the specification. The client gets the same either way: with `openid`, there is always a `sub`.

## A claim does not belong to a scope

They are separate things, and a scope is just one way to ask for claims:

- A **scope** is what the client may do or get. The client asks for it, and the access token has what was granted.
- A **claim** is a statement in a token or a response, such as `"email": "jane@example.com"`.

The four scopes `profile`, `email`, `address` and `phone` ask for claims, and the server may still leave some out. Other
claims get into a token without a scope that stands for them:

| Claim | How it gets there |
|---|---|
| `iss`, `sub`, `aud`, `exp`, `iat` | always in an ID token (Core section 2) |
| `auth_time` | the client sends `max_age`, or asks for the claim itself |
| any single claim, and `verified_claims` | the client names it in the `claims` parameter (`ClaimsRequest`) |
| `groups`, `roles`, `entitlements` | the server decides, see [below](#roles-and-groups) |

It is the same the other way round: many scopes ask for no claims. `tickets:read` and `offline_access` only allow
something.

### Asking for a claim without a scope

The `claims` parameter asks for a single claim by name (Core section 5.5), so no scope is needed for it:

```scala
import oauth.jose.ClaimName
import oidc.{ClaimRequest, ClaimsRequest}

ClaimsRequest(
  userinfo = Some(Map(ClaimName.Nationalities -> ClaimRequest.Voluntary)),
  idToken = Some(Map(ClaimName.AuthTime -> ClaimRequest.Essential))
)
```

The client sends this as JSON in the authentication request, next to `scope=openid`:

```json
{
  "userinfo": { "nationalities": null },
  "id_token": { "auth_time": { "essential": true } }
}
```

There are three limits:

- **The server must support it.** Its metadata then has `claims_parameter_supported: true`. When that is missing, it means
  false, and many servers do not support it.
- **The server may still leave the claim out**, even an essential one. That is no error, except where the claim itself says
  so: a `sub` with a value, or an essential `acr` with the values it must have (Core sections 5.5.1 and 5.5.1.1).
- **It is only for OpenID Connect.** It covers the ID token and the UserInfo response. There is no standard way to ask for
  a claim in an access token.

## Claims are not only about users

The claims that these scopes ask for are about the user, but claims in general are not. RFC 7519 (JWT) section 2 defines a
claim as "a piece of information asserted about a subject", and that subject can be anything:

| Claims about | Examples | In this library |
|---|---|---|
| a person | `name`, `email`, `birthdate` | `StandardClaims` |
| what a person belongs to or may do | `groups`, `roles`, `entitlements` | `AccessTokenClaims` |
| a sign-in | `auth_time`, `acr`, `amr` | `IdTokenClaims`, `AccessTokenClaims` |
| the token itself | `iss`, `aud`, `exp`, `jti` | all classes of token claims, each with those it needs |
| a client | `client_id`, and `sub` when no user is involved | `AccessTokenClaims`, `AssertionClaims` |

So `sub` is not always a user. In an access token that a client got for itself, it names the client (RFC 9068 section 2.2),
and in a JWT with which a client authenticates, it is the `client_id` (RFC 7523 section 3).

## Other names with a fixed meaning

There is no official list of scopes: IANA keeps none. Few specifications define a name, and most leave that to the server.
Besides those above, there are:

| Scope | What it gives | Defined by | Constant |
|---|---|---|---|
| `stun` | a client may use a STUN or TURN server, which helps two devices to connect | RFC 7635 section 3 | `ScopeToken.Stun` |
| `uma_protection` | an API may register resources and ask for permission tickets | UMA 2.0 Federated Authorization section 1.2 | `ScopeToken.UmaProtection` |
| `grant_management_query`, `grant_management_revoke` | a client may look at, or revoke, its grants (`oauth.grants`) | Grant Management for OAuth 2.0 section 6.1 (draft) | `ScopeToken.GrantManagementQuery`, `GrantManagementRevoke` |
| `ssf.read`, `ssf.manage` | a receiver of security events may read, or change, its stream | CAEP Interoperability Profile section 2.7.3 (draft) | `ScopeToken.SsfRead`, `SsfManage` |
| `device_sso` | a secret with which another app on the device can sign the user in (`oidc.nativesso`) | OpenID Connect Native SSO section 3.1 (draft) | `StandardScope.DeviceSso` |
| `doc` | the user's identity documents, together with the `claims` parameter | iGov for OpenID Connect section 4.2 (draft) | `StandardScope.Doc` |

The names in a draft can still change. Names that you see in examples, such as `read`, `write` or `calendar`, are only
examples.

## Roles and groups

No specification defines a scope for these. RFC 9068 section 2.2.3.1 recommends three claims instead, `groups`, `roles` and
`entitlements`, for a server that wants to put them in an access token. They are in `AccessTokenClaims`, and which scope
asks for them, if any, is up to the server. A server that has such a scope can add it to the map of this library:

```scala
val claimsOfScopes = StandardScope.Claims + (ScopeToken("roles") -> Set(ClaimName.Roles))
```

## In this library

One name is a `ScopeToken`, and the whole list is a `Scope`:

```scala
import oauth.*
import oidc.StandardScope

val granted = Scope(StandardScope.OpenId, StandardScope.Email, ScopeToken("tickets:read"))

granted.includes(Scope(ScopeToken("tickets:read"))) // true: what an API checks
StandardScope.claims(granted)                       // email and email_verified
```

The map `StandardScope.Claims` holds the scopes that ask for claims, and OpenID Connect Core section 5.4 names only four:
`profile`, `email`, `address` and `phone`. `openid` is not in it, because it asks for a login and not for claims about the
person.

`StandardScope.claims` looks the scopes up in this map. For any other scope it returns nothing, which means that the scope
asks for no claims about the person by itself, and not that it gives no access.
