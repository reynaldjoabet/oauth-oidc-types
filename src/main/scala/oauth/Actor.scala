package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.jose.*

// RFC 8693, OAuth 2.0 Token Exchange.

/** An `act` or `may_act` (sections 4.1 and 4.4): who acts for the subject of a token, and in `act` who acted before
  * them. Only the outermost one counts for access decisions.
  *
  * @param act
  *   who acted before this one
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
