package oauth

/** Lists that OAuth and OpenID Connect send as one text with single spaces, such as `scope` and `acr_values`. */
object SpaceSeparated {

  /** The items in their order. The empty text, and a space at either end or doubled, give an empty item, which `item`
    * should refuse.
    */
  def parse[A](value: String)(item: String => Either[String, A]): Either[String, List[A]] =
    value.split(" ", -1).foldRight[Either[String, List[A]]](Right(Nil)) { (text, items) =>
      for { parsed <- item(text); rest <- items } yield parsed :: rest
    }

  def render[A <: String](items: List[A]): String = items.mkString(" ")
}
