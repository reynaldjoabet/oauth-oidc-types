package oauth

import com.github.plokhotnyuk.jsoniter_scala.macros.JsonCodecMaker
import munit.FunSuite

/** What [[FormCodec.derived]] refuses, and the names it gives to parameters. */
class FormCodecSuite extends FunSuite {
  import FormCodecSuite.*

  test("derived: refuses two fields with the same parameter name") {
    interceptMessage[IllegalArgumentException]("requirement failed: More than one field is sent as first_name")(
      FormCodec.derived[SameName]
    )
  }

  test("derived: refuses a field with the name of a parameter in a group") {
    given FormCodec[Group] = FormCodec.derived
    interceptMessage[IllegalArgumentException]("requirement failed: More than one field is sent as client_id")(
      FormCodec.derived[SameNameAsGroup]
    )
  }

  test("derivedWith: uses the new name, and refuses one for a field that is not there") {
    assertEquals(FormCodec.derivedWith[Group]("clientId" -> "id").names, Set("id"))
    interceptMessage[IllegalArgumentException]("requirement failed: Renamed, but not a field: clientID")(
      FormCodec.derivedWith[Group]("clientID" -> "id")
    )
  }

  test("derived: the compiler says what a field without a codec needs") {
    val message = compileErrors("FormCodec.derived[WithoutCodec]")
    assert(
      message.contains(
        "A field of type oauth.FormCodecSuite.Plain cannot be sent as a parameter: it needs a FormValue"
      ),
      message
    )
  }

  test("a field has the same name in a form as in a JSON document") {
    assertEquals(FormCodec.snakeCase("jwksURI"), "jwks_uri")
    assertEquals(FormCodec.snakeCase("sha256Hash"), "sha_256_hash")
    // Every name of up to 7 characters, made of the kinds of characters that the rules tell apart.
    val names = Iterator.iterate(List("a", "B"))(_.flatMap(name => List("a", "B", "1", "_").map(name + _))).take(7)
    names.flatten.foreach(name =>
      assertEquals(FormCodec.snakeCase(name), JsonCodecMaker.enforce_snake_case(name), name)
    )
  }
}

object FormCodecSuite {
  final case class SameName(firstName: Option[ClientId], first_name: Option[ClientId])
  final case class Group(clientId: ClientId)
  final case class SameNameAsGroup(clientId: ClientId, group: Group)
  final class Plain
  final case class WithoutCodec(plain: Plain)
}
