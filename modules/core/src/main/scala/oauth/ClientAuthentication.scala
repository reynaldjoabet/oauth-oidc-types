package oauth

/** What a form says about who the client is (RFC 6749 section 2.3, RFC 7521 section 4.2). It is a document of its own,
  * because it is sent in the same way with every request to the server: to the token endpoint, and for revocation,
  * introspection, device, pushed and backchannel requests.
  *
  * {{{
  * FormDocument.write(request, ClientAuthentication.ClientSecretPost(clientId, clientSecret))
  * FormDocument.read[ClientAuthentication](body)
  * }}}
  */
enum ClientAuthentication derives CanEqual {

  /** Nothing in the form. The client is in the `Authorization` header, or the request does not need one. */
  case Absent

  /** Only the client id, which proves nothing: a client without a secret, or one whose proof is a certificate or an
    * [[oauth.attestation.ClientAttestation]].
    */
  case ClientIdOnly(clientId: ClientId)

  /** The client secret ([[ClientAuthenticationMethod.ClientSecretPost]]). */
  case ClientSecretPost(clientId: ClientId, clientSecret: ClientSecret)

  /** A signed JWT. It names the client itself, so the client id is not needed. If it is there, the server checks that
    * both are the same client.
    */
  case Assertion(
      clientAssertion: ClientAssertion,
      clientAssertionType: ClientAssertionType = ClientAssertionType.JwtBearer,
      clientId: Option[ClientId] = None
  )
}

object ClientAuthentication {
  private val idOnly: FormCodec[ClientIdOnly]     = FormCodec.derived
  private val secret: FormCodec[ClientSecretPost] = FormCodec.derived
  private val assertion: FormCodec[Assertion]     = FormCodec.derived

  /** Refuses a request with both a secret and an assertion: a client must not use more than one method in a request
    * (RFC 6749 section 2.3).
    */
  given FormCodec[ClientAuthentication] =
    FormCodec[ClientAuthentication](secret.names ++ assertion.names) { parameters =>
      val hasSecret    = parameters.contains(ParameterName.ClientSecret)
      val hasAssertion =
        parameters.contains(ParameterName.ClientAssertion) || parameters.contains(ParameterName.ClientAssertionType)
      if (hasSecret && hasAssertion) Left("Should not have both client_secret and client_assertion")
      else if (hasSecret) secret.read(parameters)
      else if (hasAssertion) assertion.read(parameters)
      else if (parameters.contains(ParameterName.ClientId)) idOnly.read(parameters)
      else Right(Absent)
    } {
      case Absent                 => FormParameters()
      case sent: ClientIdOnly     => idOnly.write(sent)
      case sent: ClientSecretPost => secret.write(sent)
      case sent: Assertion        => assertion.write(sent)
    }
}
