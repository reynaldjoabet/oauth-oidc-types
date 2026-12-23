package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import io.github.iltotore.iron.constraint.all.*
import oauth.*
import oauth.JsonCodecs.given

// OpenID Connect Core 1.0: the ID token and the request for it.

/** An ID token in compact form (section 2), signed, or signed and then encrypted. Only the shape is checked, not the
  * signature.
  */
final class IdToken private (value: String :| CompactJwt) extends Credential[CompactJwt](value)
object IdToken extends CredentialCompanion[IdToken, CompactJwt](new IdToken(_))

/** The `nonce` of an authentication request, repeated in the ID token (section 2). Case-sensitive. */
type Nonce = Nonce.T
object Nonce extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `sub` of an ID token (section 2): at most 255 ASCII characters, never given to another user of the same issuer.
  * Case-sensitive.
  */
type SubjectIdentifier = SubjectIdentifier.T
object SubjectIdentifier
    extends RefinedSubtype[String, DescribedAs[Match["\\p{ASCII}{1,255}"], "Should be 1 to 255 ASCII characters"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `at_hash` or `c_hash` (sections 3.1.3.6 and 3.3.2.11): the left half of the hash of an access token or a code. */
type TokenHash = TokenHash.T
object TokenHash extends RefinedSubtype[String, Base64UrlText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The claims of an ID token (sections 2 and 3.3.2.11). Claims about the person are read separately, as
  * [[StandardClaims]].
  */
final case class IdTokenClaims(
    iss: Issuer,
    sub: SubjectIdentifier,
    aud: Audience,
    exp: Instant,
    iat: Instant,
    authTime: Option[Instant] = None,
    // Required if the request had one, and must be the same
    nonce: Option[Nonce] = None,
    acr: Option[Acr] = None,
    amr: Option[List[Amr]] = None,
    azp: Option[ClientId] = None,
    atHash: Option[TokenHash] = None,
    cHash: Option[TokenHash] = None,
    // Front-Channel Logout section 3, Back-Channel Logout section 2.1
    sid: Option[SessionId] = None
) derives CanEqual

object IdTokenClaims {
  given JsonValueCodec[IdTokenClaims] = JsonCodecMaker.make(JsonCodecs.config)
}

/** An `id_token` next to the members of an OAuth token response (section 3.1.3.3). */
final case class OpenIdTokenResponse(oauthResponse: TokenResponse, idToken: IdToken) derives CanEqual

object OpenIdTokenResponse {
  private final case class IdTokenOnly(idToken: IdToken)
  private given JsonValueCodec[IdTokenOnly] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[OpenIdTokenResponse] =
    JsonCodecs.merged[TokenResponse, IdTokenOnly, OpenIdTokenResponse]((response, added) =>
      OpenIdTokenResponse(response, added.idToken)
    )(response => (response.oauthResponse, IdTokenOnly(response.idToken)))
}
