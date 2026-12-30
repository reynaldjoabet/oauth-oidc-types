package oidc.ciba

import oauth.*
import oauth.grants.{GrantId, GrantManagementAction}

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** Asks the server to sign a user in on their own device (section 7.1). The answer is a
  * [[BackchannelAuthenticationResponse]] or an [[oauth.ErrorResponse]]. The client always has to prove who it is, for
  * example with [[oauth.ClientAuthentication]].
  *
  * A request with a `request` is refused, because it must have no other parameters: read a
  * [[SignedBackchannelAuthenticationRequest]] instead.
  *
  * @param scope
  *   has [[oidc.StandardScope.OpenId]]
  * @param clientNotificationToken
  *   what the server calls the client back with. Required with [[DeliveryMode.Ping]] and [[DeliveryMode.Push]]
  * @param acrValues
  *   how the user should sign in, the preferred one first
  * @param bindingMessage
  *   shown on both devices, so it should be short
  * @param requestedExpiry
  *   how long the client wants the request to work
  */
final case class BackchannelAuthenticationRequest(
    scope: Scope,
    hint: UserHint,
    clientNotificationToken: Option[ClientNotificationToken] = None,
    acrValues: Option[NonEmptyList[Acr]] = None,
    bindingMessage: Option[BindingMessage] = None,
    userCode: Option[CibaUserCode] = None,
    requestedExpiry: Option[PositiveSeconds] = None,
    // RFC 8707 section 2
    resource: List[ResourceUri] = Nil,
    // RFC 9396 section 2
    authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None,
    // Grant Management for OAuth 2.0 section 5.2, a draft
    grantId: Option[GrantId] = None,
    grantManagementAction: Option[GrantManagementAction] = None
) derives CanEqual

object BackchannelAuthenticationRequest {
  given FormCodec[BackchannelAuthenticationRequest] =
    FormCodec.derived[BackchannelAuthenticationRequest].checked { parameters =>
      val hasRequestParameter = parameters.contains(ParameterName.Request)
      Either.cond(
        !hasRequestParameter,
        (),
        "Should be read as a SignedBackchannelAuthenticationRequest: it has a request"
      )
    }
}
