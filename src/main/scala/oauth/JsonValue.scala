package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import java.nio.charset.StandardCharsets.UTF_8

/** Any JSON value, kept as it was read, for a member whose kind depends on another one. Compared as text, so `1.0` is
  * not equal to `1`. For an object, see [[JsonObject]].
  */
final case class JsonValue private (json: String) derives CanEqual

object JsonValue {
  def apply(value: String): JsonValue  = new JsonValue(writeToStringReentrant(value)(using text))
  def apply(value: Long): JsonValue    = new JsonValue(value.toString)
  def apply(value: Boolean): JsonValue = new JsonValue(value.toString)

  /** Reads JSON: `either("\"a\"")` is the text `a`, and `either("a")` is refused. */
  def either(json: String): Either[String, JsonValue] = JsonDocument.read[JsonValue](json)

  /** The JSON of a value that has a codec. */
  def of[A: JsonValueCodec](value: A): JsonValue = new JsonValue(writeToStringReentrant(value))

  private val text: JsonValueCodec[String] = new JsonValueCodec[String] {
    def nullValue: String                                    = ""
    def decodeValue(in: JsonReader, default: String): String = in.readString(default)
    def encodeValue(value: String, out: JsonWriter): Unit    = out.writeVal(value)
  }

  given JsonValueCodec[JsonValue] = new JsonValueCodec[JsonValue] {
    def nullValue: JsonValue = null.asInstanceOf[JsonValue]

    def decodeValue(in: JsonReader, default: JsonValue): JsonValue =
      new JsonValue(String(in.readRawValAsBytes(), UTF_8).trim)

    def encodeValue(value: JsonValue, out: JsonWriter): Unit = out.writeRawVal(value.json.getBytes(UTF_8))
  }
}
