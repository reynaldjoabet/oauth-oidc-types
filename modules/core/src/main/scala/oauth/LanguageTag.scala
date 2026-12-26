package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** A language, such as `en` or `fr-CA` (BCP 47, RFC 5646). Only the shape is checked, not whether the language is
  * registered. Upper and lower case mean the same.
  */
type LanguageTag = LanguageTag.T
object LanguageTag
    extends RefinedSubtype[String, DescribedAs[CompiledMatch[
      "[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*+"
    ], "Should be a language tag such as en or fr-CA"]] {
  given CanEqual[T, T] = CanEqual.derived
}
