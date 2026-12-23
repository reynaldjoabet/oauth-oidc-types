package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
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

  /** `NumericDate` (RFC 7519 section 2): seconds since 1970. It may have a fraction when read; whole seconds are
    * written.
    */
  given numericDate: JsonValueCodec[Instant] = new JsonValueCodec[Instant] {
    def nullValue: Instant = null.asInstanceOf[Instant]

    def decodeValue(in: JsonReader, default: Instant): Instant = {
      val seconds = in.readDouble()
      if (seconds.abs > 253402300799d) in.decodeError("Should be a time before the year 10000")
      else {
        val whole = seconds.floor
        Instant.ofEpochSecond(whole.toLong, ((seconds - whole) * 1e9).toLong)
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
      val json = in.readRawValAsBytes()
      val both =
        for { a <- JsonDocument.readNested[A](json); b <- JsonDocument.readNested[B](json) } yield join(a, b)
      both.fold(message => in.decodeError(message), identity)
    }

    def encodeValue(value: C, out: JsonWriter): Unit = {
      val (a, b)  = split(value)
      val members =
        List(writeToArrayReentrant(a), writeToArrayReentrant(b))
          .map(json => json.slice(1, json.length - 1))
          .filter(_.nonEmpty)
      out.writeRawVal(
        "{".getBytes ++ members.reduceOption(_ ++ ",".getBytes ++ _).getOrElse(Array.empty[Byte]) ++ "}".getBytes
      )
    }
  }
}
