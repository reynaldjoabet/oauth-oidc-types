package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import JsonCodecs.given

// RFC 7662, OAuth 2.0 Token Introspection.

/** What the authorization server knows about a token. When `active` is false, nothing else should be there (section
  * 2.2).
  */
final case class IntrospectionResponse(
    // RFC 7662 section 2.2
    active: Boolean,
    scope: Option[Scope] = None,
    clientId: Option[ClientId] = None,
    username: Option[Username] = None,
    tokenType: Option[TokenType] = None,
    exp: Option[Instant] = None,
    iat: Option[Instant] = None,
    nbf: Option[Instant] = None,
    sub: Option[Subject] = None,
    aud: Option[Audience] = None,
    iss: Option[TokenIssuer] = None,
    jti: Option[JwtId] = None,
    // RFC 8705 section 3.2 and RFC 9449 section 6.2: the caller has to check it
    cnf: Option[Confirmation] = None,
    // RFC 8693 section 4
    act: Option[Actor] = None,
    mayAct: Option[Actor] = None,
    // RFC 9396 section 9.2
    authorizationDetails: Option[List[AuthorizationDetail]] = None,
    // RFC 9470 section 6.2
    acr: Option[Acr] = None,
    authTime: Option[Instant] = None,
    // RFC 8485
    vot: Option[VectorOfTrust] = None,
    vtm: Option[WebUrl] = None,
    // RFC 9200 section 5.9.2
    aceProfile: Option[AceProfile] = None,
    cnonce: Option[Base64Url] = None,
    cti: Option[Base64Url] = None,
    exi: Option[Seconds] = None,
    // User-Managed Access (UMA) 2.0 Federated Authorization section 5.1.1
    permissions: Option[List[JsonObject]] = None
) derives CanEqual

object IntrospectionResponse {
  given JsonValueCodec[IntrospectionResponse] = JsonCodecMaker.make(JsonCodecs.config)

  /** The answer for a token that is unknown, expired, revoked or not for the caller. */
  val Inactive: IntrospectionResponse = IntrospectionResponse(active = false)
}
