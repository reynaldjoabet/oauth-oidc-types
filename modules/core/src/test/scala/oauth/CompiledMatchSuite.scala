package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.any.DescribedAs
import testkit.TypeSuite

class CompiledMatchSuite extends TypeSuite {
  import CompiledMatchSuite.*

  rule("CompiledMatch", Code.either)("ab", "zz")("", "a", "abc", "AB", "ab\n", " ab")

  test("the message is the expression, or the description around it") {
    assertEquals("x".refineEither[CompiledMatch["[a-z]{2}"]].left.toOption, Some("Should match [a-z]{2}"))
    assertEquals(Code.either("x").left.toOption, Some("Should be two letters"))
  }

  test("a literal is checked while compiling, and a value that is not known then is refused") {
    assertEquals(Code("ab"): String, "ab")
    assert(compileErrors("Code(\"abc\")").contains("Should be two letters"))
    assert(compileErrors("Code(\"ab\".reverse)").nonEmpty)
  }
}

object CompiledMatchSuite {
  type Code = Code.T
  object Code extends RefinedSubtype[String, DescribedAs[CompiledMatch["[a-z]{2}"], "Should be two letters"]]
}
