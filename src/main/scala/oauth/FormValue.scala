package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import io.github.iltotore.iron.*

/** How one value is sent as a parameter. */
trait FormValue[A] {

  /** The value, or what is wrong with it. The message does not repeat the text. */
  def parse(text: String): Either[String, A]
  def render(value: A): String
}

object FormValue {
  def apply[A](read: String => Either[String, A])(write: A => String): FormValue[A] = new FormValue[A] {
    def parse(text: String): Either[String, A] = read(text)
    def render(value: A): String               = write(value)
  }

  /** A parameter whose value is JSON, such as `claims`. */
  def json[A: JsonValueCodec]: FormValue[A] = FormValue(JsonDocument.read[A](_))(JsonDocument.write(_))

  given FormValue[Boolean] = FormValue(_.toBooleanOption.toRight("Should be true or false"))(_.toString)

  given ironText: [Rule] => RuntimeConstraint[String, Rule] => FormValue[String :| Rule] =
    FormValue(_.refineEither[Rule])(value => value)

  given ironNumber: [Rule] => RuntimeConstraint[Long, Rule] => FormValue[Long :| Rule] =
    FormValue(_.toLongOption.toRight("Should be a whole number").flatMap(_.refineEither[Rule]))(_.toString)

  /** A type such as `ClientId`. It has the same value at run time as the iron type it is made of. */
  given refined: [A] => (mirror: RefinedType.Mirror[A]) => (value: FormValue[mirror.IronType]) => FormValue[A] =
    value.asInstanceOf[FormValue[A]]

  /** A list in one parameter, separated by spaces, such as `acr_values`. */
  given spaceSeparated: [A <: String] => (item: FormValue[A]) => FormValue[NonEmptyList[A]] =
    FormValue(SpaceSeparated.parse(_)(item.parse).flatMap(NonEmptyList.either))(SpaceSeparated.render(_))
}
