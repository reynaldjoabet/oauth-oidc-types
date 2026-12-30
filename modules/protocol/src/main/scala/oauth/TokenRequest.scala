package oauth

import oauth.device.DeviceCode as DeviceLoginCode
import oauth.jose.AudienceMember
import oauth.pkce.CodeVerifier
import oauth.uma.{PermissionTicket, PushedClaims}
import oauth.uma.*

/** What a client sends to the token endpoint, one case for each `grant_type`. The answer is a [[TokenResponse]] or an
  * [[ErrorResponse]]. Who the client is comes with it in the form, see [[ClientAuthentication]], or in the header.
  *
  * The `resource` of each says which of the APIs the token is for (RFC 8707 section 2.2), and `authorizationDetails`
  * what it is for (RFC 9396 section 6).
  */
enum TokenRequest derives CanEqual {

  /** RFC 6749 section 4.1.3.
    *
    * @param redirectUri
    *   required if the authorization request had one, and then the same
    * @param codeVerifier
    *   required if the authorization request had a `code_challenge` (RFC 7636 section 4.5)
    */
  case AuthorizationCode(
      code: oauth.AuthorizationCode,
      redirectUri: Option[RedirectUri] = None,
      codeVerifier: Option[CodeVerifier] = None,
      resource: List[ResourceUri] = Nil,
      authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None
  )

  /** RFC 6749 section 6.
    *
    * @param scope
    *   for a token that can do less. It must not have a scope that was not granted before
    */
  case RefreshToken(
      refreshToken: oauth.RefreshToken,
      scope: Option[Scope] = None,
      resource: List[ResourceUri] = Nil,
      authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None
  )

  /** RFC 6749 section 4.4.2. */
  case ClientCredentials(
      scope: Option[Scope] = None,
      resource: List[ResourceUri] = Nil,
      authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None
  )

  /** RFC 6749 section 4.3.2. RFC 9700 section 2.4 forbids this grant. */
  case Password(
      username: Username,
      password: oauth.Password,
      scope: Option[Scope] = None,
      resource: List[ResourceUri] = Nil
  )

  /** RFC 7523 section 2.1. The client authentication is optional. */
  case JwtBearer(
      assertion: JwtAssertion,
      scope: Option[Scope] = None,
      resource: List[ResourceUri] = Nil,
      authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None
  )

  /** RFC 8628 section 3.4. The client repeats it until the user has finished. */
  case DeviceCode(deviceCode: DeviceLoginCode, resource: List[ResourceUri] = Nil)

  /** RFC 8693 section 2.1. The answer has an `issuedTokenType`.
    *
    * @param subjectToken
    *   for whom the new token is
    * @param actor
    *   who acts for them
    * @param audience
    *   the services the token is for, by a name that the server knows, where `resource` has their address
    */
  case TokenExchange(
      subjectToken: SecurityToken,
      subjectTokenType: TokenTypeId,
      actor: Option[ActorToken] = None,
      requestedTokenType: Option[TokenTypeId] = None,
      audience: List[AudienceMember] = Nil,
      scope: Option[Scope] = None,
      resource: List[ResourceUri] = Nil,
      authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None
  )

  /** User-Managed Access (UMA) 2.0 Grant section 3.3.1. The error can have a new ticket.
    *
    * @param claims
    *   about the person who asks, so that the server need not ask them
    * @param pct
    *   from an earlier answer, instead of the same claims again
    * @param rpt
    *   an access token whose permissions the new one should have as well
    */
  case UmaTicket(
      ticket: PermissionTicket,
      claims: Option[PushedClaims] = None,
      pct: Option[PersistedClaimsToken] = None,
      rpt: Option[AccessToken] = None,
      scope: Option[Scope] = None
  )

  /** Another grant type. `FormDocument.read` reads the parameters as the class of that grant, for example
    * `oidc.ciba.CibaTokenRequest` or `oidc.issuance.PreAuthorizedCodeTokenRequest`.
    *
    * @param parameters
    *   all of the request, also the `grant_type`
    */
  case Other(grantType: GrantType, parameters: FormParameters)
}

object TokenRequest {
  private val authorizationCode: FormCodec[AuthorizationCode] = grant(GrantType.AuthorizationCode, FormCodec.derived)
  private val refreshToken: FormCodec[RefreshToken]           = grant(GrantType.RefreshToken, FormCodec.derived)
  private val clientCredentials: FormCodec[ClientCredentials] = grant(GrantType.ClientCredentials, FormCodec.derived)
  private val password: FormCodec[Password]                   = grant(GrantType.Password, FormCodec.derived)
  private val jwtBearer: FormCodec[JwtBearer]                 = grant(GrantType.JwtBearer, FormCodec.derived)
  private val deviceCode: FormCodec[DeviceCode]               = grant(GrantType.DeviceCode, FormCodec.derived)
  private val tokenExchange: FormCodec[TokenExchange]         = grant(GrantType.TokenExchange, FormCodec.derived)
  private val umaTicket: FormCodec[UmaTicket]                 = grant(GrantType.UmaTicket, FormCodec.derived)

  /** Adds the `grant_type` to the codec of a request, and refuses a request with another one. For a grant type of your
    * own as well.
    */
  def grant[A](grantType: GrantType, others: FormCodec[A]): FormCodec[A] =
    FormCodec(others.names + ParameterName.GrantType) { parameters =>
      grantTypeOf(parameters).flatMap { submittedGrantType =>
        if (submittedGrantType == grantType) others.read(parameters) else Left(s"grant_type: Should be $grantType")
      }
    }(request => FormParameters((ParameterName.GrantType: String) -> grantType).and(others.write(request)))

  private def grantTypeOf(parameters: FormParameters): Either[String, GrantType] =
    parameters.read[GrantType](ParameterName.GrantType).flatMap(_.toRight("grant_type: Is missing"))

  given FormCodec[TokenRequest] = {
    val codecsByGrantType: Map[GrantType, FormCodec[? <: TokenRequest]] = Map(
      GrantType.AuthorizationCode -> authorizationCode,
      GrantType.RefreshToken      -> refreshToken,
      GrantType.ClientCredentials -> clientCredentials,
      GrantType.Password          -> password,
      GrantType.JwtBearer         -> jwtBearer,
      GrantType.DeviceCode        -> deviceCode,
      GrantType.TokenExchange     -> tokenExchange,
      GrantType.UmaTicket         -> umaTicket
    )
    FormCodec[TokenRequest](codecsByGrantType.values.flatMap(_.names).toSet) { parameters =>
      grantTypeOf(parameters).flatMap { grantType =>
        codecsByGrantType.get(grantType).fold(Right(Other(grantType, parameters)))(_.read(parameters))
      }
    } {
      case request: AuthorizationCode => authorizationCode.write(request)
      case request: RefreshToken      => refreshToken.write(request)
      case request: ClientCredentials => clientCredentials.write(request)
      case request: Password          => password.write(request)
      case request: JwtBearer         => jwtBearer.write(request)
      case request: DeviceCode        => deviceCode.write(request)
      case request: TokenExchange     => tokenExchange.write(request)
      case request: UmaTicket         => umaTicket.write(request)
      case Other(_, parameters)       => parameters
    }
  }
}
