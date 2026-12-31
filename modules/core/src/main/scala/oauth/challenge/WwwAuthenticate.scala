package oauth.challenge

import io.github.iltotore.iron.*
import java.util.Locale
import oauth.*
import scala.annotation.tailrec

/** Reads and writes the `WWW-Authenticate` header (RFC 9110 sections 11.2, 11.3 and 11.6.1). */
object WwwAuthenticate {

  /** The challenges in the value of one header. A response can have the header several times: read each of them.
    *
    * Parameters that a challenge does not know are skipped, as RFC 9449 section 7.1 says, and an empty one counts as
    * not sent, which is our own rule. A parameter that is there twice is refused. The message names the parameter, but
    * does not repeat its value.
    */
  def read(header: String): Either[String, List[Challenge]] =
    for {
      raw        <- Parser(header).challenges(0, Nil)
      challenges <- all(raw)(challenge)
    } yield challenges

  /** The value of a header with this challenge. For several challenges, send one header for each: some clients cannot
    * read two in one (RFC 9110 section 11.6.1).
    *
    * Fails only for a character that is not printable ASCII, for example in an [[oauth.Acr]], and for a
    * [[Challenge.Other]] that does not follow the grammar. A line break could otherwise add a header of its own.
    */
  def write(challenge: Challenge): Either[String, String] = challenge match {
    case sent: Challenge.Bearer                    => render(AuthScheme.Bearer, Challenge.bearer.write(sent).entries)
    case sent: Challenge.Dpop                      => render(AuthScheme.DPoP, Challenge.dpop.write(sent).entries)
    case sent: Challenge.Uma                       => render(AuthScheme.Uma, Challenge.uma.write(sent).entries)
    case Challenge.Other(scheme, parameters, None) => render(scheme, parameters.toList)
    case Challenge.Other(scheme, parameters, Some(text)) if parameters.isEmpty =>
      text.refineEither[Token68].map(valid => s"$scheme $valid")
    case Challenge.Other(_, _, Some(_)) => Left("Should have parameters or a token68, and not both")
  }

  private def render(scheme: AuthScheme, parameters: List[(String, String)]): Either[String, String] = {
    val lowerNames = parameters.map((name, _) => name.toLowerCase(Locale.ROOT))
    lowerNames.diff(lowerNames.distinct).headOption match {
      case Some(duplicate) => Left(s"$duplicate: Should not be there more than once")
      case None            =>
        all(parameters) { (name, value) =>
          if (!name.forall(isTokenChar) || name.isEmpty) Left("The name of a parameter should be a token")
          else if (!value.forall(char => char >= ' ' && char <= '~')) Left(s"$name: Should be printable ASCII")
          else Right(s"$name=\"${value.replace("\\", "\\\\").replace("\"", "\\\"")}\"")
        }.map(texts => if (texts.isEmpty) scheme else texts.mkString(s"$scheme ", ", ", ""))
    }
  }

  private def all[A, B](items: List[A])(f: A => Either[String, B]): Either[String, List[B]] = {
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

  /** A challenge whose values are not checked yet. The parameters are in reverse order, with names in lower case. */
  final private case class Raw(scheme: AuthScheme, parameters: List[(String, String)], token68: Option[String])

  private def challenge(raw: Raw): Either[String, Challenge] = {
    val names                                                      = raw.parameters.map((name, _) => name)
    def as[A <: Challenge](codec: FormCodec[A]): Either[String, A] =
      if (raw.token68.isDefined) Left(s"${raw.scheme}: Should have parameters")
      else codec.read(FormParameters(raw.parameters.reverse*))
    names.diff(names.distinct).headOption match {
      case Some(name)                                   => Left(s"$name: Should not be there more than once")
      case None if raw.scheme.sameAs(AuthScheme.Bearer) => as(Challenge.bearer)
      case None if raw.scheme.sameAs(AuthScheme.DPoP)   => as(Challenge.dpop)
      case None if raw.scheme.sameAs(AuthScheme.Uma)    => as(Challenge.uma)
      case None => Right(Challenge.Other(raw.scheme, raw.parameters.toMap, raw.token68))
    }
  }

  private def isTokenChar(char: Char): Boolean     = isLetterOrDigit(char) || "!#$%&'*+-.^_`|~".indexOf(char.toInt) >= 0
  private def isToken68Char(char: Char): Boolean   = isLetterOrDigit(char) || "-._~+/".indexOf(char.toInt) >= 0
  private def isLetterOrDigit(char: Char): Boolean =
    (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9')
  private def isSpace(char: Char): Boolean = char == ' ' || char == '\t'

  /** Goes through the text once. A comma separates both the parameters of a challenge and the challenges, so what
    * follows a name decides which of the two it is: a parameter has a `=`.
    */
  final private class Parser(text: String) {

    /** `found` is in reverse order. */
    @tailrec
    final def challenges(from: Int, found: List[Raw]): Either[String, List[Raw]] = {
      val start = skip(from, char => isSpace(char) || char == ',')
      if (start == text.length) if (found.isEmpty) Left("Should have a challenge") else Right(found.reverse)
      else {
        val end  = skip(start, isTokenChar)
        val next = skip(end, isSpace)
        AuthScheme.either(text.substring(start, end)) match {
          case Left(_)                                    => Left("Should have the name of a scheme or parameter")
          case Right(_) if at(next, '=') && found.isEmpty => Left("Should start with a scheme")
          case Right(_) if at(next, '=') && found.head.token68.isDefined =>
            Left(s"${found.head.scheme}: Should have parameters or a token68, and not both")
          case Right(_) if at(next, '=') =>
            parameter(start, found) match {
              case Left(message)        => Left(message)
              case Right((after, more)) => challenges(after, more)
            }
          case Right(scheme) =>
            val challengesWithScheme = Raw(scheme, Nil, None) :: found
            if (isEndOfItem(next)) challenges(next, challengesWithScheme)
            else if (next == end) Left(s"$scheme: Should be followed by a space")
            else {
              val endOfToken68 = skip(skip(next, isToken68Char), _ == '=')
              if (endOfToken68 > next && !at(next, '=') && isEndOfItem(skip(endOfToken68, isSpace)))
                challenges(endOfToken68, Raw(scheme, Nil, Some(text.substring(next, endOfToken68))) :: found)
              else
                parameter(next, challengesWithScheme) match {
                  case Left(message)        => Left(message)
                  case Right((after, more)) => challenges(after, more)
                }
            }
        }
      }
    }

    /** Adds the parameter that starts here to the last challenge. */
    private def parameter(start: Int, found: List[Raw]): Either[String, (Int, List[Raw])] = {
      val endOfName   = skip(start, isTokenChar)
      val name        = text.substring(start, endOfName).toLowerCase(Locale.ROOT)
      val equalsIndex = skip(endOfName, isSpace)
      if (name.isEmpty || !at(equalsIndex, '=')) Left("Should have parameters of the form name=value")
      else
        for {
          read <- value(name, skip(equalsIndex + 1, isSpace))
          (text, after) = read
          _ <- Either.cond(isEndOfItem(skip(after, isSpace)), (), s"$name: Should be followed by a comma")
        } yield (
          after,
          found match {
            case last :: others => last.copy(parameters = (name, text) :: last.parameters) :: others
            case Nil            => Nil
          }
        )
    }

    /** A token or a quoted string (RFC 9110 sections 5.6.2 and 5.6.4), and where it ends. */
    private def value(name: String, start: Int): Either[String, (String, Int)] =
      if (at(start, '"')) quoted(name, start + 1, StringBuilder())
      else {
        val end = skip(start, isTokenChar)
        Either.cond(end > start, (text.substring(start, end), end), s"$name: Should be a token or a quoted string")
      }

    @tailrec
    private def quoted(name: String, from: Int, read: StringBuilder): Either[String, (String, Int)] =
      if (at(from, '"')) Right((read.toString, from + 1))
      else {
        val index = if (at(from, '\\')) from + 1 else from
        if (index >= text.length) Left(s"$name: Should end with a quote")
        else if (isControl(text.charAt(index))) Left(s"$name: Should not have control characters")
        else quoted(name, index + 1, read.append(text.charAt(index)))
      }

    private def isControl(char: Char): Boolean = (char < ' ' && char != '\t') || char == '\u007f'

    private def at(index: Int, char: Char): Boolean = index < text.length && text.charAt(index) == char

    private def isEndOfItem(index: Int): Boolean = index == text.length || at(index, ',')

    @tailrec
    private def skip(from: Int, matches: Char => Boolean): Int =
      if (from < text.length && matches(text.charAt(from))) skip(from + 1, matches) else from
  }
}
