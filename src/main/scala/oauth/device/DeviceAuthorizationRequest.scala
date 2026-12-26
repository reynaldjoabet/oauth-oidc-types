package oauth.device

import oauth.*

// RFC 8628, OAuth 2.0 Device Authorization Grant.

/** Starts a login on a device without a browser or keyboard (section 3.1). The answer is a
  * [[DeviceAuthorizationResponse]]. A client without a secret sends [[oauth.ClientAuthentication.ClientIdOnly]] with
  * it.
  */
final case class DeviceAuthorizationRequest(
    scope: Option[Scope] = None,
    // RFC 8707 section 2
    resource: List[ResourceUri] = Nil,
    // RFC 9396 section 2
    authorizationDetails: Option[NonEmptyList[AuthorizationDetail]] = None
) derives CanEqual

object DeviceAuthorizationRequest {
  given FormCodec[DeviceAuthorizationRequest] = FormCodec.derived
}
