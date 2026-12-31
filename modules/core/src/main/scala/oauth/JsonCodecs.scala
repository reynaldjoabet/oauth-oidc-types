package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import java.math.RoundingMode
import java.time.Instant

/** What the JSON documents of `oauth` and `oidc` are read and written with. For adding documents of your own; to read
  * or write one, use [[JsonDocument]].
  */
object JsonCodecs {

  /** The config of every derived document. Names are in snake_case, as the specifications write them. A list that is
    * missing is not the same as an empty one, so an empty one is written, and one that is required has to be there.
    * Members the class does not know are skipped. `inline`, because `JsonCodecMaker.make` reads its config while
    * compiling.
    */
  inline def config: CodecMakerConfig =
    CodecMakerConfig
      .withFieldNameMapper(JsonCodecMaker.enforce_snake_case)
      .withTransientEmpty(false)
      .withRequireCollectionFields(true)

  /** A value that is one JSON string. */
  def text[A](parse: String => Either[String, A])(render: A => String): JsonValueCodec[A] = new JsonValueCodec[A] {
    // jsoniter's convention: the value for a JSON null, also the start value of a required field. Never returned.
    def nullValue: A = null.asInstanceOf[A]

    def decodeValue(in: JsonReader, default: A): A =
      Option(in.readString(null))
        .toRight("expected a string, not null")
        .flatMap(parse)
        .fold(message => in.decodeError(message), identity)

    def encodeValue(value: A, out: JsonWriter): Unit = out.writeVal(render(value))
  }

  /** A value whose JSON is that of another class, with a check that the class alone cannot express: for example that
    * exactly one of two members is there.
    */
  def checked[A: JsonValueCodec as members, B](parse: A => Either[String, B])(render: B => A): JsonValueCodec[B] =
    new JsonValueCodec[B] {
      def nullValue: B = null.asInstanceOf[B]

      def decodeValue(in: JsonReader, default: B): B =
        parse(members.decodeValue(in, members.nullValue)).fold(message => in.decodeError(message), identity)

      def encodeValue(value: B, out: JsonWriter): Unit = members.encodeValue(render(value), out)
    }

  /** A name in a JSON object that is used as a map. */
  def key[A <: String](parse: String => Either[String, A]): JsonKeyCodec[A] = new JsonKeyCodec[A] {
    def decodeKey(in: JsonReader): A = parse(in.readKeyAsString()).fold(message => in.decodeError(message), identity)

    def encodeKey(name: A, out: JsonWriter): Unit = out.writeKey(name)
  }

  /** A list that must not be empty. */
  given nonEmptyList: [A: JsonValueCodec] => JsonValueCodec[NonEmptyList[A]] = {
    given JsonValueCodec[List[A]] = JsonCodecMaker.make
    checked[List[A], NonEmptyList[A]](NonEmptyList.either)(list => list)
  }

  /** One value, or a list of them. A single one is written without the list. */
  def oneOrMore[A: JsonValueCodec as elementCodec]: JsonValueCodec[NonEmptyList[A]] =
    new JsonValueCodec[NonEmptyList[A]] {
      private val listCodec: JsonValueCodec[NonEmptyList[A]] = nonEmptyList[A]

      def nullValue: NonEmptyList[A] = listCodec.nullValue

      def decodeValue(in: JsonReader, default: NonEmptyList[A]): NonEmptyList[A] = {
        val isList = in.isNextToken('[')
        in.rollbackToken()
        if (isList) listCodec.decodeValue(in, listCodec.nullValue)
        else NonEmptyList(elementCodec.decodeValue(in, elementCodec.nullValue))
      }

      def encodeValue(value: NonEmptyList[A], out: JsonWriter): Unit = value match {
        case only :: Nil => elementCodec.encodeValue(only, out)
        case _           => listCodec.encodeValue(value, out)
      }
    }

  private val maxEpochSeconds: BigDecimal = BigDecimal(253402300799L)
  private val OpenBrace: Byte             = '{'.toByte
  private val CloseBrace: Byte            = '}'.toByte
  private val Comma: Byte                 = ','.toByte

  private def isJsonObject(json: Array[Byte]): Boolean =
    json.length >= 2 && json(0) == OpenBrace && json(json.length - 1) == CloseBrace

  /** `NumericDate` (RFC 7519 section 2): seconds since 1970. It may have a fraction when read; whole seconds are
    * written.
    */
  given numericDate: JsonValueCodec[Instant] = new JsonValueCodec[Instant] {
    def nullValue: Instant = null.asInstanceOf[Instant]

    def decodeValue(in: JsonReader, default: Instant): Instant = {
      val epochSeconds = in.readBigDecimal(null)
      if (epochSeconds eq null) in.decodeError("expected a number, not null")
      else if (epochSeconds.abs > maxEpochSeconds) in.decodeError("Should be a time before the year 10000")
      else {
        val exact        = epochSeconds.bigDecimal
        val wholeSeconds = exact.setScale(0, RoundingMode.FLOOR)
        val nanos = exact.subtract(wholeSeconds).movePointRight(9).setScale(0, RoundingMode.FLOOR).longValueExact()
        Instant.ofEpochSecond(wholeSeconds.longValueExact(), nanos)
      }
    }

    def encodeValue(value: Instant, out: JsonWriter): Unit = out.writeVal(value.getEpochSecond)
  }

  /** One JSON object that holds the members of two classes, for a specification that adds members to a document of
    * another one. The two must have no member in common.
    */
  def merged[A: JsonValueCodec as first, B: JsonValueCodec as second, C](join: (A, B) => C)(
      split: C => (A, B)
  ): JsonValueCodec[C] = new JsonValueCodec[C] {
    def nullValue: C = null.asInstanceOf[C]

    def decodeValue(in: JsonReader, default: C): C = {
      val json         = in.readRawValAsBytes()
      val mergedResult =
        for {
          firstValue <- JsonDocument.readNested[A](json); secondValue <- JsonDocument.readNested[B](json)
        } yield join(firstValue, secondValue)
      mergedResult.fold(message => in.decodeError(message), identity)
    }

    def encodeValue(value: C, out: JsonWriter): Unit = {
      val (firstValue, secondValue) = split(value)
      val firstJson                 = writeToArrayReentrant(firstValue)
      val secondJson                = writeToArrayReentrant(secondValue)
      require(isJsonObject(firstJson) && isJsonObject(secondJson), "Should be a JSON object")
      val firstLength  = firstJson.length - 2
      val secondLength = secondJson.length - 2
      val bothNonEmpty = firstLength > 0 && secondLength > 0
      val mergedBytes  = new Array[Byte](2 + firstLength + secondLength + (if (bothNonEmpty) 1 else 0))
      var offset       = 0
      mergedBytes(offset) = OpenBrace
      offset += 1
      if (firstLength > 0) {
        System.arraycopy(firstJson, 1, mergedBytes, offset, firstLength)
        offset += firstLength
      }
      if (bothNonEmpty) {
        mergedBytes(offset) = Comma
        offset += 1
      }
      if (secondLength > 0) {
        System.arraycopy(secondJson, 1, mergedBytes, offset, secondLength)
        offset += secondLength
      }
      mergedBytes(offset) = CloseBrace
      out.writeRawVal(mergedBytes)
    }
  }
}
