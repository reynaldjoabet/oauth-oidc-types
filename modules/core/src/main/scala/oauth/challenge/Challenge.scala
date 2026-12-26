package oauth.challenge

import oauth.*
import oauth.jose.JwsAlgorithm
import oauth.uma.PermissionTicket

/** One challenge of a `WWW-Authenticate` header: a way to get access, and why the request did not. See
  * [[WwwAuthenticate]].
  */
enum Challenge derives CanEqual {

  /** RFC 6750 section 3. The RFC requires at least one parameter, but an example of RFC 9449 section 7.2 has none. */
  case Bearer(token: TokenChallenge = TokenChallenge())

  /** RFC 9449 section 7.1. With [[ErrorCode.UseDpopNonce]], the response has a `DPoP-Nonce` header as well.
    *
    * @param algs
    *   the algorithms that the proof can be signed with. Should be there
    */
  case Dpop(token: TokenChallenge = TokenChallenge(), algs: Option[NonEmptyList[JwsAlgorithm]] = None)

  /** User-Managed Access (UMA) 2.0 Grant section 3.2.1. The status is 401.
    *
    * @param asUri
    *   the authorization server
    * @param ticket
    *   for the client's `TokenRequest.UmaTicket`
    */
  case Uma(asUri: Issuer, ticket: PermissionTicket, realm: Option[Realm] = None)

  /** A scheme that is not part of OAuth, such as `Basic`. Nothing has checked its values.
    *
    * @param parameters
    *   their names are in lower case, because upper and lower case do not matter
    * @param token68
    *   what some schemes, such as `Negotiate`, have instead of parameters
    */
  case Other(scheme: AuthScheme, parameters: Map[String, String] = Map.empty, token68: Option[String] = None)
}

object Challenge {
  private[challenge] val bearer: FormCodec[Bearer] = FormCodec.derived
  private[challenge] val dpop: FormCodec[Dpop]     = FormCodec.derived
  private[challenge] val uma: FormCodec[Uma]       = FormCodec.derived
}
