package oauth

import io.github.iltotore.iron.*

/** A list with at least one item. It is a `List` as well, so it can be used as one. */
type NonEmptyList[A] = List[A] :| AtLeastOneItem

object NonEmptyList {
  def apply[A](first: A, others: A*): NonEmptyList[A] = (first :: others.toList).assume[AtLeastOneItem]

  /** Refuses an empty list. */
  def either[A](list: List[A]): Either[String, NonEmptyList[A]] = list.refineEither[AtLeastOneItem]
}
