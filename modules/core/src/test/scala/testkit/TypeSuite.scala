package testkit

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import munit.FunSuite
import oauth.*

/** Checks a rule by the values it accepts and refuses. */
abstract class TypeSuite extends FunSuite {
  protected type Check = String => Either[String, Any]

  protected def rule(name: String, checks: Check*)(accepted: String*)(refused: String*): Unit =
    test(s"$name: accepts what its rule allows and refuses the rest") {
      checks.foreach { check =>
        accepted.foreach(input => assert(check(input).isRight, s"refused: ${input.take(200)}"))
        refused.foreach(input => assert(check(input).isLeft, s"accepted: ${input.take(200)}"))
      }
    }

  protected def hidesItsValue(credentials: Either[String, Matchable]*): Unit =
    credentials.foreach { result =>
      val credential = result.fold(message => fail(message), identity)
      assert(credential.toString.endsWith("([redacted])"), credential.getClass)
      assert(munitPrint(credential).endsWith("([redacted])"), credential.getClass)
      assert(!credential.isInstanceOf[Product], credential.getClass)
    }

  /** The members of a JSON object, each as its JSON text without spaces, and with the members inside it sorted. */
  protected def members(json: String): Map[String, String] = {
    given JsonValueCodec[String] = new JsonValueCodec[String] {
      def nullValue: String = ""

      def decodeValue(in: JsonReader, default: String): String = in.nextToken() match {
        case '{' =>
          in.rollbackToken()
          val sortedMembers = objects.decodeValue(in, Map.empty).toList.sorted
          sortedMembers.map((name, value) => s"\"$name\":$value").mkString("{", ",", "}")
        case '[' =>
          in.rollbackToken()
          lists.decodeValue(in, Nil).mkString("[", ",", "]")
        case _ =>
          in.rollbackToken()
          String(in.readRawValAsBytes()).filterNot(_.isWhitespace)
      }

      def encodeValue(value: String, out: JsonWriter): Unit = out.writeVal(value)
    }
    lazy val objects: JsonValueCodec[Map[String, String]] =
      JsonCodecMaker.make(CodecMakerConfig.withMapMaxInsertNumber(1024).withAllowRecursiveTypes(true))
    lazy val lists: JsonValueCodec[List[String]] = JsonCodecMaker.make(CodecMakerConfig.withAllowRecursiveTypes(true))
    readFromString(json)(using objects)
  }

  /** Reads a document and writes it again: no member may be lost or changed. */
  protected def keepsEverything[A: JsonValueCodec](json: String): Unit =
    JsonDocument.read[A](json) match {
      case Left(message)   => fail(message)
      case Right(document) => assertEquals(members(JsonDocument.write(document)), members(json))
    }

  protected def refuses[A: JsonValueCodec](json: String, message: String): Unit =
    JsonDocument.read[A](json) match {
      case Left(errorMessage) => assert(errorMessage.contains(message), errorMessage)
      case Right(_)           => fail(s"accepted: $json")
    }

  /** Reads a form and writes it again: no parameter may be lost or changed. Their order does not matter. */
  protected def keepsForm[A: FormCodec](form: String)(using munit.Location): Unit = {
    val originalParameters = parameters(form)
    FormDocument.read[A](originalParameters) match {
      case Left(message)   => fail(message)
      case Right(document) =>
        assertEquals(parameters(FormDocument.write(document)).entries.sorted, originalParameters.entries.sorted)
    }
  }

  protected def refusesForm[A: FormCodec](form: String, message: String)(using munit.Location): Unit =
    FormDocument.read[A](parameters(form)) match {
      case Left(errorMessage) => assert(errorMessage.contains(message), errorMessage)
      case Right(_)           => fail(s"accepted: $form")
    }

  /** Line breaks are only there for reading. */
  protected def parameters(form: String): FormParameters =
    FormParameters.either(form.filterNot(_.isWhitespace)).fold(message => fail(message), identity)

  /** The longest value that is accepted, and one character more. `text` makes a valid value of a length. */
  protected def longest(name: String, max: Int, checks: Check*)(text: Int => String)(using munit.Location): Unit =
    test(s"$name: at most $max characters") {
      checks.foreach { check =>
        assert(check(text(max)).isRight)
        assert(check(text(max + 1)).left.exists(_.contains(s"maximum length of $max")))
      }
    }
}
