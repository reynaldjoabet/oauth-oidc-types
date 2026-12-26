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

  /** How many actors a chain may have when it is read, the first one included. The RFC has no limit; this one is our
    * own rule. A longer chain is refused, because reading it could use up the stack.
    */
  inline val MaxActors = 100

  private final case class Members(
      sub: Option[Subject],
      iss: Option[TokenIssuer],
      clientId: Option[ClientId],
      act: Option[Actor]
  )

  // One codec for each actor of the chain, and at the end one that refuses to read another.
  private def upTo(actors: Int): JsonValueCodec[Actor] =
    if (actors == 0) refused
    else {
      given JsonValueCodec[Actor]   = upTo(actors - 1)
      given JsonValueCodec[Members] = JsonCodecMaker.make(JsonCodecs.config)
      JsonCodecs.checked[Members, Actor](members =>
        Right(Actor(members.sub, members.iss, members.clientId, members.act))
      )(actor => Members(actor.sub, actor.iss, actor.clientId, actor.act))
    }

  // Only reading is limited: what is written comes from our own code.
  private def refused: JsonValueCodec[Actor] = new JsonValueCodec[Actor] {
    def nullValue: Actor = null.asInstanceOf[Actor]

    def decodeValue(in: JsonReader, default: Actor): Actor =
      in.decodeError(s"Should have at most $MaxActors actors in each other")

    def encodeValue(actor: Actor, out: JsonWriter): Unit = codec.encodeValue(actor, out)
  }

  given codec: JsonValueCodec[Actor] = upTo(MaxActors)
}
