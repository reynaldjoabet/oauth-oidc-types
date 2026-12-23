package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given

// RFC 8693, OAuth 2.0 Token Exchange. Its response is a [[TokenResponse]] with an `issued_token_type`.

/** What kind of token something is, such as `subject_token_type`: a URI (section 3). */
type TokenTypeId = TokenTypeId.T
object TokenTypeId extends RefinedSubtype[String, AbsoluteUri] {
  given CanEqual[T, T] = CanEqual.derived

  val AccessToken: TokenTypeId  = TokenTypeId("urn:ietf:params:oauth:token-type:access_token")
  val RefreshToken: TokenTypeId = TokenTypeId("urn:ietf:params:oauth:token-type:refresh_token")
  val IdToken: TokenTypeId      = TokenTypeId("urn:ietf:params:oauth:token-type:id_token")
  val Saml1: TokenTypeId        = TokenTypeId("urn:ietf:params:oauth:token-type:saml1")
  val Saml2: TokenTypeId        = TokenTypeId("urn:ietf:params:oauth:token-type:saml2")
  val Jwt: TokenTypeId          = TokenTypeId("urn:ietf:params:oauth:token-type:jwt")
}

/** A `subject_token` or `actor_token` (section 2.1). It may be of any kind, so only its characters are checked. */
final class SecurityToken private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object SecurityToken extends CredentialCompanion[SecurityToken, VisibleAscii](new SecurityToken(_))

/** An `act` or `may_act` (sections 4.1 and 4.4): who acts for the subject of a token, and in `act` who acted before
  * them. Only the outermost one counts for access decisions.
  */
final case class Actor(
    sub: Option[Subject] = None,
    iss: Option[TokenIssuer] = None,
    clientId: Option[ClientId] = None,
    act: Option[Actor] = None
) derives CanEqual

object Actor {

  // Nothing limits how deep it can be nested, so limit the size of what is read before reading it.
  given JsonValueCodec[Actor] = JsonCodecMaker.make(JsonCodecs.config.withAllowRecursiveTypes(true))
}
