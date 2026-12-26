package oauth.challenge

import oauth.*

/** What a challenge for an access token can say, for `Bearer` and `DPoP` alike.
  *
  * If the request had no token, there should be no error in it (RFC 6750 section 3.1).
  *
  * @param realm
  *   which part of the server this is about
  * @param scope
  *   what the token needs
  * @param error
  *   why the token was refused
  * @param errorDescription
  *   for developers, not for the user
  * @param errorUri
  *   a page about the error
  * @param acrValues
  *   how the user has to have signed in, the best first. One of them is enough
  * @param maxAge
  *   how long ago that may have been
  * @param resourceMetadata
  *   where the [[oauth.metadata.ProtectedResourceMetadata]] of the API is, which names its authorization servers
  */
final case class TokenChallenge(
    // RFC 6750 section 3
    realm: Option[Realm] = None,
    scope: Option[Scope] = None,
    error: Option[ErrorCode] = None,
    errorDescription: Option[ErrorDescription] = None,
    errorUri: Option[ErrorUri] = None,
    // RFC 9470 section 3
    acrValues: Option[NonEmptyList[Acr]] = None,
    maxAge: Option[Seconds] = None,
    // RFC 9728 section 5.1
    resourceMetadata: Option[HttpsUrl] = None
) derives CanEqual {

  /** The status of the response with this challenge, as RFC 6750 section 3.1, RFC 9449 section 7.1 and the examples of
    * RFC 9470 section 3 have it. None for an error that these RFCs do not define.
    */
  def status: Option[Int] = error match {
    case None                                           => Some(401)
    case Some(ErrorCode.InvalidRequest)                 => Some(400)
    case Some(ErrorCode.InvalidToken)                   => Some(401)
    case Some(ErrorCode.InvalidDpopProof)               => Some(401)
    case Some(ErrorCode.UseDpopNonce)                   => Some(401)
    case Some(ErrorCode.InsufficientUserAuthentication) => Some(401)
    case Some(ErrorCode.InsufficientScope)              => Some(403)
    case Some(_)                                        => None
  }
}

object TokenChallenge {
  given FormCodec[TokenChallenge] = FormCodec.derived
}
