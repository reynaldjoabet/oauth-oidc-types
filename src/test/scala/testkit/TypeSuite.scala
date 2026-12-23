package testkit

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import munit.FunSuite
import oauth.JsonDocument

/** Checks a rule by the values it accepts and refuses. */
abstract class TypeSuite extends FunSuite {
  protected type Check = String => Either[String, Any]

  protected def rule(name: String, checks: Check*)(accepted: String*)(refused: String*): Unit =
    test(s"$name: accepts what its rule allows and refuses the rest") {
      checks.foreach { check =>
        accepted.foreach(v => assert(check(v).isRight, s"refused: ${v.take(200)}"))
        refused.foreach(v => assert(check(v).isLeft, s"accepted: ${v.take(200)}"))
      }
    }

  protected def hidesItsValue(credentials: Either[String, Matchable]*): Unit =
    credentials.foreach { result =>
      val credential = result.fold(message => fail(message), identity)
      assert(credential.toString.endsWith("([redacted])"), credential.getClass)
      assert(munitPrint(credential).endsWith("([redacted])"), credential.getClass)
      assert(!credential.isInstanceOf[Product], credential.getClass)
    }

  /** The members of a JSON object, each as its JSON text without spaces. */
  protected def members(json: String): Map[String, String] = {
    given JsonValueCodec[String] = new JsonValueCodec[String] {
      def nullValue: String                                    = ""
      def decodeValue(in: JsonReader, default: String): String =
        String(in.readRawValAsBytes()).filterNot(_.isWhitespace)
      def encodeValue(value: String, out: JsonWriter): Unit = out.writeVal(value)
    }
    given JsonValueCodec[Map[String, String]] = JsonCodecMaker.make(CodecMakerConfig.withMapMaxInsertNumber(1024))
    readFromString[Map[String, String]](json)
  }

  /** Reads a document and writes it again: no member may be lost or changed. */
  protected def keepsEverything[A: JsonValueCodec](json: String): Unit =
    JsonDocument.read[A](json) match {
      case Left(message)   => fail(message)
      case Right(document) => assertEquals(members(JsonDocument.write(document)), members(json))
    }

  protected def refuses[A: JsonValueCodec](json: String, message: String): Unit =
    JsonDocument.read[A](json) match {
      case Left(found) => assert(found.contains(message), found)
      case Right(_)    => fail(s"accepted: $json")
    }
}
