package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*

// OpenID Connect Core 1.0 section 5.5.1.

/** How one claim is asked for in a [[ClaimsRequest]]. A claim that is missing from the answer is no error, not even an
  * essential one, except where the claim itself says so: `sub` and `acr` do.
  *
  * @param essential
  *   whether the client needs the claim for what the user wants to do
  * @param value
  *   the value that the claim must have. Otherwise it is left out, and for `sub` the login fails
  * @param values
  *   the values that the claim may have, the preferred one first
  */
final case class ClaimRequest(
    essential: Boolean = false,
    value: Option[JsonValue] = None,
    values: Option[List[JsonValue]] = None
) derives CanEqual

object ClaimRequest {

  /** Asks for the claim without more. In JSON it is `null`. */
  val Voluntary: ClaimRequest = ClaimRequest()
  val Essential: ClaimRequest = ClaimRequest(essential = true)

  private val members: JsonValueCodec[ClaimRequest] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[ClaimRequest] = new JsonValueCodec[ClaimRequest] {
    def nullValue: ClaimRequest = Voluntary

    def decodeValue(in: JsonReader, default: ClaimRequest): ClaimRequest =
      if (in.isNextToken('n')) in.readNullOrError(Voluntary, "expected null or an object")
      else {
        in.rollbackToken()
        members.decodeValue(in, Voluntary)
      }

    def encodeValue(value: ClaimRequest, out: JsonWriter): Unit =
      if (value == Voluntary) out.writeNull() else members.encodeValue(value, out)
  }
}
