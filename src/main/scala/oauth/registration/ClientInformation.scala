package oauth.registration

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** What the server adds when it registers a client (RFC 7591 section 3.2.1, RFC 7592 section 3).
  *
  * @param clientSecretExpiresAt
  *   required with a client secret. 1970-01-01T00:00:00Z means that it does not expire
  * @param registrationAccessToken
  *   lets the client read and change its registration
  * @param registrationClientUri
  *   where it does that
  */
final case class ClientInformation(
    clientId: ClientId,
    clientSecret: Option[ClientSecret] = None,
    clientIdIssuedAt: Option[Instant] = None,
    clientSecretExpiresAt: Option[Instant] = None,
    registrationAccessToken: Option[RegistrationAccessToken] = None,
    registrationClientUri: Option[HttpsUrl] = None
) derives CanEqual

object ClientInformation {
  given JsonValueCodec[ClientInformation] = JsonCodecMaker.make(JsonCodecs.config)
}
