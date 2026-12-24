# Federated SSO and OpenID Federation

The names are alike, but they answer different questions:

- **Federated SSO** is about a user logging in.
- **OpenID Federation** is about whether two servers may trust each other.

| | Federated SSO | OpenID Federation 1.0 |
|---|---|---|
| Question | Who is this user? | Is this server or app what it says it is, and may I trust it? |
| What it is | a way of logging in, not one specification | a specification of the OpenID Foundation, not an RFC |
| How it works | OpenID Connect or SAML | signed statements about each party, up to a trust anchor that both sides know |
| Result | an ID token about the user | the metadata and keys of the other party, checked |
| Example | "Sign in with your university account" | an app and a university that never registered with each other, but belong to the same network of universities |

## How they fit together

Before a user of one organization can log in at an app of another, the app and the login server have to know each other:
client id, keys and redirect URIs.

- **Without OpenID Federation**, that is usually set up for each pair, by an administrator or with dynamic registration.
- **With OpenID Federation**, both sides check each other through the trust anchor, with no setup between the two. The
  specification has two ways to do it (section 12): automatic registration, where the app just sends its login request,
  and explicit registration, where it registers first.

The login after that is ordinary OpenID Connect. OpenID Federation does not replace federated SSO, but the setup before
it.

## What Keycloak calls them

| Keycloak's name | What it is |
|---|---|
| Single Sign-On | several apps of one server share a login |
| Identity Brokering | Keycloak sends the user to another server to log in: federated SSO |
| User Federation | Keycloak checks the login itself, but the users are in LDAP or Active Directory |

OpenID Federation is none of these. We found nothing about it in Keycloak's administration guide or its source files in
December 2026.

## In this library

| For | Types |
|---|---|
| Federated SSO | none of its own. The server that sends the user on is a client of the other one, and uses `oauth` and `oidc`: `IdToken`, `TokenResponse`, `OpenIdProviderMetadata` |
| OpenID Federation | `oidc.federation`: `EntityStatementClaims`, `TrustMarkClaims`, `MetadataPolicy` and others, and `ClientRegistrationType` in `oauth.registration` |
| Apps of one vendor that share a login on a phone | `oidc.nativesso`: Native SSO, which has nothing to do with federation |

The library has the types only. It does not check signatures or trust chains, and does not apply metadata policies.
