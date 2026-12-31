package oauth

import scala.annotation.tailrec

/** Lists that OAuth and OpenID Connect send as one text with single spaces, such as `scope` and `acr_values`. */
object SpaceSeparated {

  /** The items in their order. The empty text, and a space at either end or doubled, give an empty item, which `item`
    * should refuse.
    */
  def parse[A](value: String)(item: String => Either[String, A]): Either[String, List[A]] = {
    val parts = value.split(" ", -1)
    @tailrec
    def loop(index: Int, parsed: List[A]): Either[String, List[A]] =
      if (index == parts.length) Right(parsed.reverse)
      else
        item(parts(index)) match {
          case Right(found)  => loop(index + 1, found :: parsed)
          case Left(message) => Left(message)
        }
    loop(0, Nil)
  }

  def render[A <: String](items: List[A]): String = items.mkString(" ")
}
