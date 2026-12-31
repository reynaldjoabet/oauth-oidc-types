package oauth

import io.github.iltotore.iron.Constraint
import io.github.iltotore.iron.constraint.string.Match
import java.util.concurrent.ConcurrentHashMap
import java.util.regex.Pattern
import scala.compiletime.constValue

/** The whole text matches the regular expression `V`. The same rule as iron's `Match`, but the expression is compiled
  * once. With `Match` inside a `DescribedAs`, and in every codec of iron-jsoniter, it is compiled again for each value
  * (iron 3.4.1), which takes far longer than the match itself.
  */
final class CompiledMatch[V <: String]

object CompiledMatch {
  // Never grows without limit: the keys are the expressions written in types, not values that somebody sends.
  private val patterns: ConcurrentHashMap[String, Pattern] = ConcurrentHashMap()

  /** Called by the code that the check of a value becomes. To check a text yourself, use the type that has the rule. */
  def matches(value: String, regex: String): Boolean = {
    val cached  = patterns.get(regex)
    val pattern = if (cached ne null) cached else patterns.computeIfAbsent(regex, Pattern.compile)
    pattern.matcher(value).matches
  }

  inline given [V <: String] => Constraint[String, CompiledMatch[V]] {

    /** The compiler folds `value == value` to `true` for a literal only. Iron checks that one while compiling, as for a
      * `Match`; any other value is checked at run time.
      */
    override inline def test(inline value: String): Boolean = inline (value == value) match {
      case true => Match.given_Constraint_String_Match[V].test(value)
      case _    => matches(value, constValue[V])
    }

    override inline def message: String = "Should match " + constValue[V]
  }
}
