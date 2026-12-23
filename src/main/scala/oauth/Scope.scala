package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import io.github.iltotore.iron.*

/** One scope, a `scope-token` (RFC 6749 section 3.3). */
type ScopeToken = ScopeToken.T
object ScopeToken extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `scope` (RFC 6749 section 3.3): at least one [[ScopeToken]]. Their order does not matter. */
final case class Scope private (tokens: Set[ScopeToken]) derives CanEqual {

  /** The tokens separated by spaces, as OAuth sends them. Sorted, so the same scope always gives the same text. */
  def render: String = tokens.toList.sorted[String].mkString(" ")
}

object Scope {
  def apply(first: ScopeToken, others: ScopeToken*): Scope = new Scope(others.toSet + first)

  /** None for the empty set, which is not a scope. */
  def fromSet(tokens: Set[ScopeToken]): Option[Scope] = Option.when(tokens.nonEmpty)(new Scope(tokens))

  /** Reads tokens separated by single spaces. */
  def either(value: String): Either[String, Scope] =
    SpaceSeparated.parse(value)(ScopeToken.either).map(tokens => new Scope(tokens.toSet))

  given JsonValueCodec[Scope] = JsonCodecs.text(either)(_.render)
}
