package oauth.introspection

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.jose.*
import oauth.JsonCodecs.given
import oauth.*

// RFC 7662, OAuth 2.0 Token Introspection.

/** What the authorization server knows about a token. When `active` is false, nothing else should be there (section
  * 2.2).
  *
  * @param active
  *   whether the token can be used now
  * @param clientId
  *   the client that the token was issued to
  * @param username
  *   a name of the user for people to read. To recognise the user, use `sub`
  * @param sub
  *   usually the user who authorized the token
  * @param aud
  *   who the token is for. The caller checks that it is one of them
  * @param cnf
  *   the key the token is bound to. The caller checks that the sender has it
  * @param act
  *   who acts for the subject
  * @param mayAct
  *   who may act for the subject
  * @param authorizationDetails
  *   what the token allows in detail
  * @param acr
  *   how the user signed in
  * @param authTime
  *   when the user signed in
  * @param vot
  *   how sure the server is of who the user is
  * @param vtm
  *   the page that explains `vot`
  * @param cti
  *   the id of a token in CBOR (CWT)
  * @param exi
  *   how long the token works, counted by an API without a clock
  * @param permissions
  *   what the token allows with User-Managed Access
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
