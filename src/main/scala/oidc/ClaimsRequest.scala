package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*
import oauth.jose.*

// OpenID Connect Core 1.0 section 5.5.

/** The `claims` parameter of an authentication request: claims to return in addition to those of the scopes. A server
  * supports it only if its metadata has `claims_parameter_supported`.
  *
  * {{{
  * ClaimsRequest(idToken = Some(Map(ClaimName.AuthTime -> ClaimRequest.Essential)))
  * }}}
  *
  * `verified_claims` (OpenID Connect for Identity Assurance) is asked for with members of its own, which are skipped.
  *
  * @param userinfo
  *   claims for the UserInfo response. The response type must then return an access token
  * @param idToken
  *   claims for the ID token
  */
final case class ClaimsRequest(
    userinfo: Option[Map[ClaimName, ClaimRequest]] = None,
    idToken: Option[Map[ClaimName, ClaimRequest]] = None
) derives CanEqual

object ClaimsRequest {
  private given JsonKeyCodec[ClaimName] = new JsonKeyCodec[ClaimName] {
    def decodeKey(in: JsonReader): ClaimName =
      ClaimName.either(in.readKeyAsString()).fold(message => in.decodeError(message), identity)

    def encodeKey(name: ClaimName, out: JsonWriter): Unit = out.writeKey(name)
  }

  given JsonValueCodec[ClaimsRequest] = JsonCodecMaker.make(JsonCodecs.config)
}
