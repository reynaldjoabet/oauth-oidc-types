package oauth

import io.github.iltotore.iron.*

// How a client proves who it is: RFC 7591 section 2, RFC 7521, RFC 7523 and RFC 8705.

/** A `token_endpoint_auth_method`. IANA keeps the list. */
type ClientAuthenticationMethod = ClientAuthenticationMethod.T
object ClientAuthenticationMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7591 section 2
  val Public: ClientAuthenticationMethod            = ClientAuthenticationMethod("none")
  val ClientSecretBasic: ClientAuthenticationMethod = ClientAuthenticationMethod("client_secret_basic")
  val ClientSecretPost: ClientAuthenticationMethod  = ClientAuthenticationMethod("client_secret_post")
  // OpenID Connect Core section 9
  val ClientSecretJwt: ClientAuthenticationMethod = ClientAuthenticationMethod("client_secret_jwt")
  val PrivateKeyJwt: ClientAuthenticationMethod   = ClientAuthenticationMethod("private_key_jwt")
  // RFC 8705 sections 2.1.1 and 2.2.1
  val TlsClientAuth: ClientAuthenticationMethod           = ClientAuthenticationMethod("tls_client_auth")
  val SelfSignedTlsClientAuth: ClientAuthenticationMethod = ClientAuthenticationMethod("self_signed_tls_client_auth")
}

/** A `client_assertion_type`: an absolute URI (RFC 7521 section 4.2). */
type ClientAssertionType = ClientAssertionType.T
object ClientAssertionType extends RefinedSubtype[String, AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 7523 section 2.2
  val JwtBearer: ClientAssertionType = ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
  // RFC 7522 section 2.2
  val Saml2Bearer: ClientAssertionType = ClientAssertionType("urn:ietf:params:oauth:client-assertion-type:saml2-bearer")
}

/** A `client_assertion` that is a JWT (RFC 7523 section 2.2). Whoever has it can act as the client until it expires. */
final class ClientAssertion private (value: String :| CompactJwt) extends Credential[CompactJwt](value)
object ClientAssertion extends CredentialCompanion[ClientAssertion, CompactJwt](new ClientAssertion(_))

/** The `assertion` of the JWT bearer grant (RFC 7523 section 2.1). */
final class JwtAssertion private (value: String :| CompactJwt) extends Credential[CompactJwt](value)
object JwtAssertion extends CredentialCompanion[JwtAssertion, CompactJwt](new JwtAssertion(_))
