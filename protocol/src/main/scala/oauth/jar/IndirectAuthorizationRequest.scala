package oauth.jar

import oauth.*

/** An authorization request whose parameters are somewhere else (RFC 9101 section 5, RFC 9126 section 4). The server
  * uses only the parameters it finds there. Others next to these are skipped, because anybody could have changed them.
  */
enum IndirectAuthorizationRequest derives CanEqual {

  /** They are in this JWT. The server checks that it names the same client. It can be the body of a pushed
    * authorization request as well (RFC 9126 section 3).
    */
  case ByValue(clientId: ClientId, request: RequestObject)

  /** They are at this URI, usually that of a [[oauth.par.PushedAuthorizationResponse]]. A server that fetches other
    * URIs must be careful, because the client chooses them (RFC 9101 section 10.4). It must not be pushed itself.
    */
  case ByReference(clientId: ClientId, requestUri: RequestUri)
}

object IndirectAuthorizationRequest {
  private val byValue: FormCodec[ByValue]         = FormCodec.derived
  private val byReference: FormCodec[ByReference] = FormCodec.derived

  given FormCodec[IndirectAuthorizationRequest] =
    FormCodec[IndirectAuthorizationRequest](byValue.names ++ byReference.names) { parameters =>
      (parameters.contains(ParameterName.Request), parameters.contains(ParameterName.RequestUri)) match {
        case (true, false)  => byValue.read(parameters)
        case (false, true)  => byReference.read(parameters)
        case (true, true)   => Left("Should not have both request and request_uri")
        case (false, false) => Left("Should have a request or a request_uri")
      }
    } {
      case sent: ByValue     => byValue.write(sent)
      case sent: ByReference => byReference.write(sent)
    }
}
