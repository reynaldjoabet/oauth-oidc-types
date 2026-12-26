package oauth

/** What the authorization endpoint sends back to the client (RFC 6749 sections 4.1.2 and 4.2.2), in the query or
  * fragment of the redirect URI or in a form. With OpenID Connect, see `oidc.OpenIdAuthorizationResponse`; for one that
  * is a JWT, `oidc.jarm.JwtAuthorizationResponse`.
  */
enum AuthorizationResponse derives CanEqual {

  /** The user agreed. What is there depends on the response type, and nothing is with `none`. The client checks that it
    * got what it asked for.
    *
    * @param state
    *   the one of the request. The client checks it before it uses anything else
    * @param iss
    *   which server answered. The client checks that it is the one it sent the user to
    */
  case Granted(
      code: Option[AuthorizationCode] = None,
      accessToken: Option[AccessToken] = None,
      tokenType: Option[TokenType] = None,
      expiresIn: Option[Seconds] = None,
      scope: Option[Scope] = None,
      state: Option[State] = None,
      // RFC 9207 section 2
      iss: Option[Issuer] = None
  )

  /** Nothing was granted (RFC 6749 sections 4.1.2.1 and 4.2.2.1). */
  case Refused(
      error: ErrorCode,
      errorDescription: Option[ErrorDescription] = None,
      errorUri: Option[ErrorUri] = None,
      state: Option[State] = None,
      // RFC 9207 section 2
      iss: Option[Issuer] = None
  )
}

object AuthorizationResponse {
  private val granted: FormCodec[Granted] = FormCodec.derived
  private val refused: FormCodec[Refused] = FormCodec.derived

  given FormCodec[AuthorizationResponse] =
    FormCodec[AuthorizationResponse](granted.names ++ refused.names) { parameters =>
      if (parameters.contains(ParameterName.Error)) refused.read(parameters) else granted.read(parameters)
    } {
      case sent: Granted => granted.write(sent)
      case sent: Refused => refused.write(sent)
    }
}
