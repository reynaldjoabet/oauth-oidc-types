package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** A list with at least one item. It is a `List` as well, so it can be used as one. */
type NonEmptyList[A] = List[A] :| MinLength[1]

object NonEmptyList {
  def apply[A](first: A, others: A*): NonEmptyList[A] = (first :: others.toList).assume[MinLength[1]]

  /** Refuses an empty list. */
  def either[A](list: List[A]): Either[String, NonEmptyList[A]] =
    Either.cond(list.nonEmpty, list.assume[MinLength[1]], "Should have at least one item")
}
