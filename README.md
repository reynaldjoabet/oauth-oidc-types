# oauth-oidc-types

Scala 3 types for OAuth 2.0 and OpenID Connect, checked with [iron](https://github.com/Iltotore/iron). Only types and
their JSON: no client, no server, no cryptography.

```scala
import oauth.*

ScopeToken("tickets:read")                    // checked while compiling
ClientId.either(fromRequest)                  // Right(...) or Left(what is wrong), at run time
JsonDocument.read[TokenResponse](body)        // every value in it is checked as well
JsonDocument.write(ErrorResponse(ErrorCode.InvalidGrant))
```

- **A type accepts what its specification allows.** Where a rule is our own, the comment on the type says so.
- **Values from outside have a longest length**, which the specifications rarely give. The limits are the defaults of
  Keycloak and Duende IdentityServer, whichever is larger; `oauth/package.scala` lists them under "Rules".
- **Credentials hide their value.** Tokens, codes and passwords print as `AccessToken([redacted])`; `.value` is the text.
- **Lists that can grow stay open.** Error codes, algorithms, grant types and the like accept any well-formed value, with
  constants for the common ones, because extensions add their own.
- **Nothing here is verified beyond its shape.** Signatures, expiry times, issuers and audiences are for the code that uses
  the types.

Constants say what they mean and when not to use them, and some types answer questions about their values:

```scala
ResponseType.CodeIdToken.defaultMode                       // Some(fragment)
ResponseType.CodeIdToken.requiredGrantTypes                // authorization_code and implicit
ClientAuthenticationMethod.PrivateKeyJwt.usesClientSecret  // false
JwsAlgorithm.HS256.usesSharedSecret                        // true
StandardScope.claims(Scope(StandardScope.Email))           // email and email_verified
granted.includes(required)                                 // for two scopes
```

For a value without a constant, these answers are `false`, `None` or empty, never a guess.

[docs/refined-types.md](docs/refined-types.md) explains when a value needs `.value`, and why.
[docs/scopes.md](docs/scopes.md) explains what a scope is, which ones ask for claims, and what claims can be about.
[docs/federation.md](docs/federation.md) explains how federated SSO and OpenID Federation differ.
[docs/path-dependent-type.md](docs/path-dependent-type.md) explains why two refined types never mix. It links to examples
from [banking](docs/path-dependent-type-banking.md) and [other production code](docs/path-dependent-type-production.md), and to
[ideas from Hearth and Kindlings](docs/path-dependent-type-hearth-kindlings.md).

## Packages

General types are in `oauth` and `oidc`. A topic with types of its own has its own package, which is imported as well:

```scala
import oauth.*
import oauth.dpop.*
```

| Package | What is in it |
|---|---|
| `oauth` | client, scope, tokens, codes, grant and response types, errors, token and introspection responses, reading JSON |
| `oauth.jose` | algorithms, keys, and the values and claims of a JWT |
| `oauth.pkce` | code verifier and challenge |
| `oauth.dpop` | the DPoP proof and its claims |
| `oauth.device` | login on another device: its codes and response |
| `oauth.registration` | what a client says about itself, at registration or at the URL that is its client id, and SPIFFE IDs |
| `oauth.metadata` | what a server or an API says about itself |
| `oauth.grants` | reading, changing and revoking what a user agreed to (a draft) |
| `oauth.attestation` | an app that proves with a key from its vendor that it is genuine (a draft) |
| `oidc` | ID token, claims about the person, authentication requests, OpenID Connect's metadata |
| `oidc.ciba` | login that the client starts and the user confirms on another device |
| `oidc.logout` | logout token and session id |
| `oidc.nativesso` | apps of one vendor that share a sign-in on a phone: device secret and token response (a draft) |
| `oidc.assurance` | claims that were checked, how, and with which evidence |
| `oidc.federation` | parties that trust each other through others: entity statements, trust marks, policies |
| `oidc.issuance` | how a wallet gets credentials: offer, issuer metadata, requests and responses |

Packages are named after topics and not after RFCs, because many types have parts from several RFCs, and RFCs get replaced.
In each one, refined types are in `package.scala` and every class has a file of its own. There are two exceptions:

- `ParameterName`, `ClaimName`, `JoseHeaderName`, `JwkMemberName` and `LanguageTag` are refined types with their own file.
- `Constraints` and `NamingConstraints` of `oidc.federation` are in `package.scala`, next to `DomainConstraint`.

## What is covered

`oauth`:

| Specification | Types |
|---|---|
| RFC 6749, RFC 6750 | client, scope, state, code, tokens, `GrantType`, `ResponseType`, `ErrorCode`, `TokenResponse`, `ErrorResponse` |
| All of OAuth | `ParameterName`: the names of request and response parameters |
| RFC 7009, RFC 7662 | `TokenTypeHint`, `IntrospectionResponse` |
| RFC 7519, RFC 7800, RFC 7638 | JWT claims, `ClaimName`, `JoseHeaderName`, `JwtType`, `Audience`, `Confirmation`, `SenderConstraint`, `EncryptedJwk`, `JwkThumbprint` |
| RFC 7516, RFC 7517, RFC 7518 | `JwsAlgorithm`, `JweAlgorithm`, `JweEncryption`, `JweCompression`, `KeyType`, `KeyCurve`, `KeyUse`, `KeyOperation`, `JwkMemberName` |
| RFC 7521, RFC 7523, RFC 8705, RFC 10070 | client authentication, `AssertionClaims`, `CertificateThumbprint`, `JwtType.ClientAuthentication` |
| RFC 7591, RFC 7592 | `ClientMetadata`, `ClientInformation`, `ClientRegistrationResponse` |
| RFC 7636 | `CodeVerifier`, `CodeChallenge`, `CodeChallengeMethod` |
| RFC 8414, RFC 9728 | `AuthorizationServerMetadata`, `ProtectedResourceMetadata` |
| RFC 8628 | `DeviceAuthorizationResponse` and its codes |
| RFC 8693 | `TokenTypeId`, `SecurityToken`, `Actor` |
| RFC 8176, RFC 9470 | `Amr`, `Acr`, and the error code `ErrorCode.InsufficientUserAuthentication` |
| RFC 8707, RFC 9396 | `ResourceUri`, `AuthorizationDetail`, `AuthorizationDetailFields` |
| RFC 9068 | `AccessTokenClaims` |
| RFC 9101, RFC 9126 | `RequestObject`, `RequestUri`, `PushedAuthorizationResponse` |
| RFC 9207 | `Issuer`, `ParameterName.Iss`, and its member of the metadata |
| RFC 9449 | `DpopProof`, `DpopProofClaims`, `DpopNonce`, `HttpMethod` |
| RFC 9701 | `IntrospectionTokenClaims`, and its members of the metadata and registration |
| RFC 10092 (identity chaining) | its member of the metadata |
| RFC 8485, Token Status List | `VectorOfTrust`, `TokenStatus` |
| RFC 9200 to RFC 9203, RFC 9431 (ACE) | `AceProfile`, and the members of the token and introspection responses |
| Grant Management (draft) | `GrantId`, `GrantManagementAction`, `GrantStatus`, and its members of the metadata and token response |
| Attestation-Based Client Authentication (draft 12) | `ClientAttestation`, `ClientAttestationProof`, their claims, `AttestationChallengeResponse`, and its members of the metadata and registration |
| Client ID Metadata Document (draft 03) | `ClientIdUrl`, `ClientIdMetadataDocument`, and its member of the metadata |
| SPIFFE Client Authentication (draft 03) | `SpiffeId`, `SpiffeIdPattern`, its values of `ClientAuthenticationMethod` and `ClientAssertionType`, and its members of the registration |
| User-Managed Access (UMA) 2.0 | `PersistedClaimsToken`, its constants, and its members of the metadata and responses |

`oidc`:

| Specification | Types |
|---|---|
| Core | `IdToken`, `IdTokenClaims`, `StandardClaims`, `UserInfoResponse`, `ClaimsRequest`, `Prompt`, `Display`, `StandardScope`, `OidcErrorCode` |
| Discovery, Dynamic Client Registration | `OpenIdProviderMetadata`, `OpenIdClientMetadata` |
| Session Management, Front-Channel and Back-Channel Logout | `SessionId`, `SessionState`, `LogoutToken`, `LogoutTokenClaims` |
| Client-Initiated Backchannel Authentication (CIBA) | `BackchannelAuthenticationResponse` and its values |
| JWT Secured Authorization Response Mode (JARM) | `AuthorizationResponseClaims`, its values of `ResponseMode` |
| Native SSO for Mobile Apps (draft 07) | `DeviceSecret`, `DeviceSecretHash`, `NativeSsoTokenResponse`, `TokenTypeId.DeviceSecret`, `StandardScope.DeviceSso`, and its members of `IdTokenClaims` and the metadata |
| Relying Party Metadata Choices | its members of `OpenIdClientMetadata` |
| Identity Assurance, its Schema Definition and Claims Registration, Attachments | `VerifiedClaims`, `Verification`, `Evidence`, `Attachment`, `IdentityAssuranceClaims`, `VerifiedClaimsRequest`, and their members of the metadata |
| Federation | `EntityStatementClaims`, `EntityType`, `FederationEntityMetadata`, `MetadataPolicy`, `Constraints`, `TrustMarkClaims`, and the answers of its endpoints |
| Verifiable Credential Issuance | `CredentialOffer`, `CredentialIssuerMetadata`, `CredentialRequest`, `CredentialResponse`, `NotificationRequest`, and the claims of key proofs and key attestations |
| Verifiable Presentations | its constants and metadata members, but not its own documents |

The constants include every value that IANA lists for these types, checked by a test against a copy of its lists of
2026-12-23. Only `ClaimName` leaves some out: those of other fields, such as telephony, domain registration and hardware
attestation. Values that published specifications define without registering them are there as well; those of drafts are
not, except for scopes and the drafts named in these tables.

The requests, which are sent as forms and not as JSON, have types for their values but no class of their own yet.
