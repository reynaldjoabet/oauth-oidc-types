package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*

/** One step of the path to a claim (appendix C). In JSON: a text, `null`, or a number. */
enum ClaimPathPart derives CanEqual {

  /** The member of an object. */
  case Name(value: String)

  /** Every item of a list. */
  case EveryItem

  /** One item of a list, counted from 0. */
  case Item(index: ItemIndex)
}

object ClaimPathPart {
  given JsonValueCodec[ClaimPathPart] = new JsonValueCodec[ClaimPathPart] {
    def nullValue: ClaimPathPart = null.asInstanceOf[ClaimPathPart]

    def decodeValue(in: JsonReader, default: ClaimPathPart): ClaimPathPart =
      in.nextToken() match {
        case '"' =>
          in.rollbackToken()
          Name(in.readString(""))
        case 'n' => in.readNullOrError(EveryItem, "Should be a text, null or a number")
        case _   =>
          in.rollbackToken()
          ItemIndex.either(in.readInt()).fold(message => in.decodeError(message), Item(_))
      }

    def encodeValue(value: ClaimPathPart, out: JsonWriter): Unit = value match {
      case Name(name)  => out.writeVal(name)
      case EveryItem   => out.writeNull()
      case Item(index) => out.writeVal(index)
    }
  }
}
