package oauth.jose

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given

/** An `aud` (RFC 7519 section 4.1.3): the recipients a token is meant for, at least one. In JSON it is an array, or a
  * single text when there is one.
  */
final case class Audience private (members: Set[AudienceMember]) derives CanEqual {
  def contains(member: AudienceMember): Boolean = members.contains(member)
}

object Audience {
  def apply(first: AudienceMember, others: AudienceMember*): Audience = new Audience(others.toSet + first)

  /** None for the empty set, which is not an audience. */
  def fromSet(members: Set[AudienceMember]): Option[Audience] = Option.when(members.nonEmpty)(new Audience(members))

  given JsonValueCodec[Audience] = new JsonValueCodec[Audience] {
    private val list: JsonValueCodec[List[AudienceMember]] = JsonCodecMaker.make

    def nullValue: Audience = null.asInstanceOf[Audience]

    def decodeValue(in: JsonReader, default: Audience): Audience = {
      val isText = in.isNextToken('"')
      in.rollbackToken()
      if (isText) AudienceMember.either(in.readString("")).fold(message => in.decodeError(message), Audience(_))
      else
        list.decodeValue(in, Nil) match {
          case Nil             => in.decodeError("Should name at least one audience")
          case first :: others => Audience(first, others*)
        }
    }

    def encodeValue(value: Audience, out: JsonWriter): Unit =
      value.members.toList.sorted[String] match {
        case only :: Nil => out.writeVal(only)
        case sorted      => list.encodeValue(sorted, out)
      }
  }
}
