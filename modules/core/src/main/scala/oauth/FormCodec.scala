package oauth

import java.util.Locale
import scala.annotation.{implicitNotFound, tailrec}
import scala.compiletime.{constValueTuple, summonAll}
import scala.deriving.Mirror

/** How a class is sent as parameters. */
trait FormCodec[A] {

  /** The parameters it knows. */
  def names: Set[String]
  def read(parameters: FormParameters): Either[String, A]
  def write(document: A): FormParameters

  /** The same with a check that the class alone cannot express. */
  final def checked(check: FormParameters => Either[String, Unit]): FormCodec[A] =
    FormCodec(names)(parameters => check(parameters).flatMap(_ => read(parameters)))(write)
}

object FormCodec {
  def apply[A](known: Set[String])(reads: FormParameters => Either[String, A])(
      writes: A => FormParameters
  ): FormCodec[A] = new FormCodec[A] {
    def names: Set[String]                                  = known
    def read(parameters: FormParameters): Either[String, A] = reads(parameters)
    def write(document: A): FormParameters                  = writes(document)
  }

  /** The codec of a case class. Names are in snake_case, as the specifications write them. The type of a field says how
    * often its parameter may be there:
    *
    *   - `A`: once
    *   - `Option[A]`: once or not at all
    *   - `List[A]`: any number of times, such as `resource`. `Option[NonEmptyList[A]]` is something else: one parameter
    *     with spaces in between
    *
    * A field whose type has a [[FormCodec]] stands for all the parameters of that class. `inline`, because the fields
    * are only known where it is called.
    *
    * Throws an `IllegalArgumentException` when two fields have the same parameter name: a reader would refuse what is
    * written, because a parameter is sent once.
    */
  inline def derived[A](using mirror: Mirror.ProductOf[A]): FormCodec[A] = derivedWith[A]()

  /** The same, for parameters whose name is not the one of the field: `derivedWith("txCode" -> "tx_code")`. Throws an
    * `IllegalArgumentException` for a name that is not a field, which would otherwise have no effect.
    */
  inline def derivedWith[A](renamed: (String, String)*)(using mirror: Mirror.ProductOf[A]): FormCodec[A] =
    product[A](
      constValueTuple[mirror.MirroredElemLabels].toList.map(_.toString),
      summonAll[Tuple.Map[mirror.MirroredElemTypes, FormField]].toList.asInstanceOf[List[FormField[Any]]],
      values => mirror.fromProduct(Tuple.fromArray(values.toArray)),
      renamed.toMap
    )

  private def product[A](
      labels: List[String],
      fields: List[FormField[Any]],
      build: List[Any] => A,
      renamed: Map[String, String]
  ): FormCodec[A] = {
    val namedFields    = labels.map(label => renamed.getOrElse(label, snakeCase(label))).zip(fields)
    val parameterNames = namedFields.flatMap((name, field) => field.names(name))
    val duplicateNames = parameterNames.diff(parameterNames.distinct).distinct
    val unknown        = renamed.keySet -- labels
    require(duplicateNames.isEmpty, s"More than one field is sent as ${duplicateNames.mkString(", ")}")
    require(unknown.isEmpty, s"Renamed, but not a field: ${unknown.mkString(", ")}")

    FormCodec(parameterNames.toSet) { parameters =>
      traverse(namedFields) { case (name, field) => field.read(name, parameters) }.map(build)
    } { document =>
      val values = document.asInstanceOf[Product].productIterator.toList
      FormParameters(namedFields.zip(values).flatMap { case ((name, field), value) => field.write(name, value) }*)
    }
  }

  private[oauth] def traverse[A, B](items: List[A])(f: A => Either[String, B]): Either[String, List[B]] = {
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

  /** The names that jsoniter gives the members of a JSON document (`enforce_snake_case`), so that a field is called the
    * same in both: `jwksURI` is `jwks_uri`, and `sha256Hash` is `sha_256_hash`. Written again here, because jsoniter's
    * is in its macros, which are not there at run time.
    */
  private[oauth] def snakeCase(label: String): String =
    label.replaceAll("(?<=[a-z])(?=[A-Z0-9])|(?<=[A-Z0-9_])(?=[A-Z0-9][a-z])", "_").toLowerCase(Locale.ROOT)
}

/** How one field of a class is sent. See [[FormCodec.derived]]. */
@implicitNotFound(
  "A field of type ${A} cannot be sent as a parameter: it needs a FormValue, or a FormCodec if it stands for several parameters"
)
trait FormField[A] {
  def names(name: String): Set[String]
  def read(name: String, parameters: FormParameters): Either[String, A]
  def write(name: String, value: A): List[(String, String)]
}

object FormField {
  private def apply[A](
      reads: (String, FormParameters) => Either[String, A]
  )(writes: (String, A) => List[(String, String)]): FormField[A] = new FormField[A] {
    def names(name: String): Set[String]                                  = Set(name)
    def read(name: String, parameters: FormParameters): Either[String, A] = reads(name, parameters)
    def write(name: String, value: A): List[(String, String)]             = writes(name, value)
  }

  private def parse[A](name: String, text: String)(using value: FormValue[A]): Either[String, A] =
    value.parse(text).left.map(message => s"$name: $message")

  given required: [A: FormValue as value] => FormField[A] =
    FormField((name, parameters) => parameters.single(name).flatMap(_.toRight(s"$name: Is missing")))((name, sent) =>
      List(name -> value.render(sent))
    )

  given optional: [A: FormValue as value] => FormField[Option[A]] =
    FormField((name, parameters) => parameters.single(name))((name, sent) =>
      sent.map(found => name -> value.render(found)).toList
    )

  given repeated: [A: FormValue as value] => FormField[List[A]] =
    FormField((name, parameters) => FormCodec.traverse(parameters.values(name))(parse(name, _)))((name, sent) =>
      sent.map(item => name -> value.render(item))
    )

  given group: [A: FormCodec as codec] => FormField[A] = new FormField[A] {
    def names(name: String): Set[String]                                  = codec.names
    def read(name: String, parameters: FormParameters): Either[String, A] = codec.read(parameters)
    def write(name: String, value: A): List[(String, String)]             = codec.write(value).entries
  }

  /** Parameters that belong together: none of them, or all that the class requires. */
  given optionalGroup: [A: FormCodec as codec] => FormField[Option[A]] = new FormField[Option[A]] {
    def names(name: String): Set[String]                                          = codec.names
    def read(name: String, parameters: FormParameters): Either[String, Option[A]] =
      if (codec.names.exists(parameters.contains)) codec.read(parameters).map(Some(_)) else Right(None)
    def write(name: String, value: Option[A]): List[(String, String)] = value.toList.flatMap(codec.write(_).entries)
  }
}
