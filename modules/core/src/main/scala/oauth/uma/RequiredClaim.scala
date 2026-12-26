package oauth.uma

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** One of the `required_claims` of an error (UMA 2.0 Grant section 3.3.6): what the server wants to know.
  *
  * @param claimTokenFormat
  *   the formats it accepts, any of them
  * @param claimType
  *   how the value is meant. Can be a URI, and any text is allowed
  * @param friendlyName
  *   the name for people
  * @param issuer
  *   who may have confirmed the claim, any of them. Any text is allowed
  * @param name
  *   the name of the claim. Any text is allowed
  */
final case class RequiredClaim(
    claimTokenFormat: Option[List[ClaimTokenFormat]] = None,
    claimType: Option[String] = None,
    friendlyName: Option[DisplayText] = None,
    issuer: Option[List[String]] = None,
    name: Option[String] = None
) derives CanEqual

object RequiredClaim {
  given JsonValueCodec[RequiredClaim] = JsonCodecMaker.make(JsonCodecs.config)
}
