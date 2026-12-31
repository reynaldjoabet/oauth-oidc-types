package oauth

import scala.annotation.tailrec

private[oauth] def traverseEither[A, B](items: List[A])(f: A => Either[String, B]): Either[String, List[B]] = {
  @tailrec
  def loop(remaining: List[A], done: List[B]): Either[String, List[B]] = remaining match {
    case Nil          => Right(done.reverse)
    case head :: tail =>
      f(head) match {
        case Right(value)  => loop(tail, value :: done)
        case Left(message) => Left(message)
      }
  }
  loop(items, Nil)
}
