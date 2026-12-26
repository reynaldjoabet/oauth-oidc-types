package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import io.github.iltotore.iron.*
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest

/** A value that gives access to whoever has it, such as a token or a password, and that met `Rule`.
  *
  * It is a class around the checked text, and not a refined type, because a refined type is a plain `String` at run
  * time and prints its value. It is not a case class either: a case class is a `Product`, whose fields test and logging
  * tools print whatever its `toString` says. [[value]] is the credential itself, for the code that sends or checks it.
  */
abstract class Credential[Rule](val value: String :| Rule) {
  override def toString: String = s"${getClass.getSimpleName}([redacted])"

  /** Takes the same time wherever the two values differ, so the time does not show how much of a guess was right. */
  override def equals(other: Any): Boolean = other match {
    case that: Credential[?] =>
      (getClass eq that.getClass) && MessageDigest.isEqual(value.getBytes(UTF_8), that.value.getBytes(UTF_8))
    case _ => false
  }

  override def hashCode: Int = value.hashCode
}

/** The companion of a [[Credential]]. It has no `apply` for literals: a credential is not written in the code. */
abstract class CredentialCompanion[C <: Credential[Rule], Rule](build: (String :| Rule) => C)(using
    rule: RuntimeConstraint[String, Rule]
) {
  given CanEqual[C, C] = CanEqual.derived

  /** Writes the credential itself, since JSON is how it travels. A value that breaks the rule is not repeated in the
    * error.
    */
  given JsonValueCodec[C] = JsonCodecs.text(either)(_.value)

  given FormValue[C] = FormValue(either)(_.value)

  /** The credential, or what is wrong with it. The message does not repeat the value. */
  def either(value: String): Either[String, C] =
    Either.cond(rule.test(value), build(value.assume[Rule]), rule.message)
}
