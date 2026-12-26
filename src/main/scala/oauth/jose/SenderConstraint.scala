package oauth.jose

/** The key or certificate a token is tied to, so that a stolen copy is useless without it. Whoever sends the token has
  * to prove to have it: see [[Confirmation.senderConstraint]].
  */
enum SenderConstraint derives CanEqual {

  /** A DPoP proof signed with this key (RFC 9449 section 6.1). */
  case Dpop(key: JwkThumbprint)

  /** A TLS connection with this client certificate (RFC 8705 section 3.1). */
  case Certificate(thumbprint: CertificateThumbprint)

  /** The token names both. Whether to ask for both or refuse the token is up to the application. */
  case DpopAndCertificate(key: JwkThumbprint, thumbprint: CertificateThumbprint)

  /** Neither: the token has a `jwk`, `jwe`, `jku` or `kid`, members this library does not know, or an empty `cnf`. It
    * is not a bearer token, so an application that cannot check the key should refuse it. That is our own advice.
    */
  case Other
}
