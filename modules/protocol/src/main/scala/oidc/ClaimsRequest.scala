package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import java.nio.charset.StandardCharsets.UTF_8
import oauth.*
import oauth.jose.*
import oidc.assurance.VerifiedClaimsRequest

// OpenID Connect Core 1.0 section 5.5.

/** The `claims` parameter of an authentication request: claims to return in addition to those of the scopes. A server
  * supports it only if its metadata has `claims_parameter_supported`.
  *
  * {{{
  * ClaimsRequest(idToken = Some(Map(ClaimName.AuthTime -> ClaimRequest.Essential)))
  * }}}
  *
  * In JSON, the verified claims (OpenID Connect for Identity Assurance section 5.3) are the member `verified_claims`
  * among the other claims.
  *
  * @param userinfo
  *   claims for the UserInfo response. The response type must then return an access token
  * @param idToken
  *   claims for the ID token
  * @param verifiedUserinfo
  *   verified claims for the UserInfo response, as one request or several
  * @param verifiedIdToken
  *   verified claims for the ID token
  */
final case class ClaimsRequest(
    userinfo: Option[Map[ClaimName, ClaimRequest]] = None,
    idToken: Option[Map[ClaimName, ClaimRequest]] = None,
    verifiedUserinfo: Option[NonEmptyList[VerifiedClaimsRequest]] = None,
    verifiedIdToken: Option[NonEmptyList[VerifiedClaimsRequest]] = None
) derives CanEqual

object ClaimsRequest {
  private type Claims   = Option[Map[ClaimName, ClaimRequest]]
  private type Verified = Option[NonEmptyList[VerifiedClaimsRequest]]

  private given JsonKeyCodec[ClaimName]                             = JsonCodecs.key(ClaimName.either)
  private given JsonValueCodec[NonEmptyList[VerifiedClaimsRequest]] = JsonCodecs.oneOrMore

  // Both kinds of claims are in one JSON object, so it is read as plain values first.
  private final case class Members(
      userinfo: Option[Map[ClaimName, JsonValue]] = None,
      idToken: Option[Map[ClaimName, JsonValue]] = None
  )
  private given JsonValueCodec[Members] = JsonCodecMaker.make(JsonCodecs.config)

  private def read[A: JsonValueCodec](value: JsonValue): Either[String, A] =
    JsonDocument.readNested[A](value.json.getBytes(UTF_8))

  private def split(members: Option[Map[ClaimName, JsonValue]]): Either[String, (Claims, Verified)] = {
    val claimMembers         = members.getOrElse(Map.empty)
    val ordinaryClaimMembers = claimMembers.removed(ClaimName.VerifiedClaims)
    for {
      claims <- ordinaryClaimMembers.foldLeft[Either[String, Map[ClaimName, ClaimRequest]]](Right(Map.empty)) {
        case (decodedSoFar, (name, value)) =>
          for { claims <- decodedSoFar; request <- read[ClaimRequest](value) } yield claims.updated(name, request)
      }
      verified <- claimMembers.get(ClaimName.VerifiedClaims) match {
        case Some(value) => read[NonEmptyList[VerifiedClaimsRequest]](value).map(Some(_))
        case None        => Right(None)
      }
    } yield (members.map(_ => claims).filterNot(_.isEmpty && verified.isDefined), verified)
  }

  private def join(claims: Claims, verified: Verified): Option[Map[ClaimName, JsonValue]] =
    Option.when(claims.isDefined || verified.isDefined) {
      claims.getOrElse(Map.empty).map((name, request) => name -> JsonValue.of(request)) ++
        verified.map(requests => ClaimName.VerifiedClaims -> JsonValue.of(requests))
    }

  given JsonValueCodec[ClaimsRequest] = JsonCodecs.checked[Members, ClaimsRequest] { members =>
    for {
      (userinfo, verifiedUserinfo) <- split(members.userinfo)
      (idToken, verifiedIdToken)   <- split(members.idToken)
    } yield ClaimsRequest(userinfo, idToken, verifiedUserinfo, verifiedIdToken)
  }(request =>
    Members(join(request.userinfo, request.verifiedUserinfo), join(request.idToken, request.verifiedIdToken))
  )
}
