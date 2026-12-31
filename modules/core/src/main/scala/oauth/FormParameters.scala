package oauth

import java.net.{URLDecoder, URLEncoder}
import java.nio.charset.StandardCharsets.UTF_8

/** The parameters of a request or response as they were sent, in their order: names and values without the encoding of
  * `application/x-www-form-urlencoded` (RFC 6749 appendix B). They can be tokens and passwords, so only the names are
  * printed.
  *
  * The values are plain text, because nothing has checked them yet. [[FormDocument.read]] does.
  */
final class FormParameters private (val entries: List[(String, String)]) {

  /** The values of one parameter. A parameter without a value counts as one that was not sent (RFC 6749 section 3.1).
    */
  def values(name: String): List[String] = entries.collect { case (`name`, value) if value.nonEmpty => value }

  def contains(name: String): Boolean = values(name).nonEmpty

  /** One parameter by itself, or what is wrong with it. For example, a server that refuses a request still needs its
    * `redirect_uri` and `state` for the answer.
    */
  def read[A: FormValue](name: ParameterName): Either[String, Option[A]] = single(name)

  private[oauth] def single[A: FormValue as value](name: String): Either[String, Option[A]] =
    values(name) match {
      case Nil         => Right(None)
      case only :: Nil => value.parse(only).map(Some(_)).left.map(message => s"$name: $message")
      case _           => Left(s"$name: Should not be sent more than once")
    }

  /** These and the others. What is in both with the same value, such as a `client_id`, is there once. */
  def and(others: FormParameters): FormParameters = {
    if (entries.isEmpty) others
    else
      others.entries match {
        case Nil         => this
        case only :: Nil => if (entries.contains(only)) this else new FormParameters(entries :+ only)
        case more        => new FormParameters(entries ++ more.filterNot(entries.toSet))
      }
  }

  /** The text for the body of a POST, or for the query or fragment of a URL. */
  def render: String =
    entries.map((name, value) => s"${URLEncoder.encode(name, UTF_8)}=${URLEncoder.encode(value, UTF_8)}").mkString("&")

  override def toString: String = entries.map((name, _) => name).mkString("FormParameters(", ", ", ")")

  override def equals(other: Any): Boolean = other match {
    case that: FormParameters => entries == that.entries
    case _                    => false
  }

  override def hashCode: Int = entries.hashCode
}

object FormParameters {
  given CanEqual[FormParameters, FormParameters] = CanEqual.derived

  /** Parameters that an HTTP library has already decoded. */
  def apply(entries: (String, String)*): FormParameters = new FormParameters(entries.toList)

  /** Reads the body of a POST, or the query or fragment of a URL without its `?` or `#`. The message does not repeat
    * the text.
    */
  def either(text: String): Either[String, FormParameters] =
    try {
      val entries = text.split('&').toList.filter(_.nonEmpty).map { entry =>
        val (name, value) = entry.span(_ != '=')
        (URLDecoder.decode(name, UTF_8), URLDecoder.decode(value.drop(1), UTF_8))
      }
      Right(new FormParameters(entries))
    } catch { case _: IllegalArgumentException => Left("Should have two hexadecimal digits after every '%'") }
}
