package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import java.nio.charset.StandardCharsets.UTF_8

/** A JSON object whose members depend on the application, kept as it was read. */
final case class JsonObject private (json: String) derives CanEqual

object JsonObject {
  val Empty: JsonObject = JsonObject("{}")

  def either(json: String): Either[String, JsonObject] = JsonDocument.read[JsonObject](json)

  /** The JSON of a document that is written as an object. Throws an `IllegalArgumentException` if the codec does not
    * write an object; for values such as a list, use [[JsonValue.of]].
    */
  def of[A: JsonValueCodec](document: A): JsonObject = {
    val json = String(writeToArrayReentrant(document), UTF_8)
    require(json.startsWith("{") && json.endsWith("}"), "Should be a JSON object")
    JsonObject(json)
  }

  given JsonValueCodec[JsonObject] = new JsonValueCodec[JsonObject] {
    def nullValue: JsonObject = null.asInstanceOf[JsonObject]

    def decodeValue(in: JsonReader, default: JsonObject): JsonObject = {
      val json = String(in.readRawValAsBytes(), UTF_8).trim
      if (json.startsWith("{")) JsonObject(json) else in.decodeError("Should be a JSON object")
    }

    def encodeValue(value: JsonObject, out: JsonWriter): Unit = out.writeRawVal(value.json.getBytes(UTF_8))
  }
}
