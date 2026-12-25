# Path-dependent types: ideas from Hearth and Kindlings

[Path-dependent types](path-dependent-type.md) explains the basics.

[Hearth](https://github.com/kubuszok/hearth) (0.4.7) is a library for writing macros, and
[Kindlings](https://github.com/kubuszok/kindlings) (0.4.2) uses it to write codecs, mocks, lenses and more. A macro
works with types it does not know yet, so both rely on type members everywhere. The examples below are our own, in plain
Scala without macros. Each says where the idea comes from.

## Hide a type, but keep what you can do with it

A list can hold columns of different types. Each column hides its type, and brings the instance that belongs to it:

```scala
trait Render[A] {
  def render(value: A): String
}

object Render {
  given Render[Int]    = value => s"number $value"
  given Render[String] = value => s"text $value"
}

sealed trait Packed[F[_]] {
  type Underlying
  implicit val Underlying: Render[Underlying]
  val value: F[Underlying]
}

object Packed {
  def apply[F[_], A: Render as instance](content: F[A]): Packed[F] = new Packed[F] {
    type Underlying = A
    implicit val Underlying: Render[A] = instance
    val value: F[A]                    = content
  }
}

def renderAll(columns: List[Packed[List]]): List[String] = columns.flatMap { column =>
  import column.Underlying as Cell
  column.value.map(cell => summon[Render[Cell]].render(cell))
}

val cells = renderAll(List(Packed(List(1, 2)), Packed(List("Ada"))))
```

The trick is in the names. The type and its instance are both called `Underlying`, so one `import` brings both and gives
them a readable name. This is an `implicit val`, because a `given` cannot be left without a value in the trait.

Useful for: table columns, form fields, or a queue whose messages each bring their own codec.

From:
[`Existential`](https://github.com/kubuszok/hearth/blob/0.4.7/hearth/src/main/scala/hearth/typed/Existentials.scala) in
Hearth.

## Let the value decide whether something can fail

A type member can take a parameter itself. Here it says what the result is wrapped in:

```scala
sealed trait Constructor[In, Out] {
  type Result[A]
  def build(input: In): Result[Out]
  def toEither(result: Result[Out]): Either[String, Out]
}

final class Always[In, Out](make: In => Out) extends Constructor[In, Out] {
  type Result[A] = A
  def build(input: In): Out                      = make(input)
  def toEither(result: Out): Either[String, Out] = Right(result)
}

final class Sometimes[In, Out](make: In => Either[String, Out]) extends Constructor[In, Out] {
  type Result[A] = Either[String, A]
  def build(input: In): Either[String, Out]                      = make(input)
  def toEither(result: Either[String, Out]): Either[String, Out] = result
}

val toLabel  = Always[Long, String](id => s"order-$id")
val toNumber = Sometimes[String, Int](text => text.toIntOption.toRight("not a number"))

val label: String               = toLabel.build(7L)
val number: Either[String, Int] = toNumber.build("443")
val unchecked: Int              = toNumber.build("443") // does not compile: Found: Either[String, Int], Required: Int

def buildAny[In, Out](constructor: Constructor[In, Out])(input: In): Either[String, Out] =
  constructor.toEither(constructor.build(input))
```

Who knows the constructor gets the exact result, with no `Either` where nothing can go wrong. Who does not, such as
`buildAny`, still handles all of them in one way.

Useful for: one interface over types with a rule (iron's `either`) and types without one.

From: [`CtorLikeOf`](https://github.com/kubuszok/hearth/blob/0.4.7/hearth/src/main/scala/hearth/std/StdExtensions.scala)
in Hearth. That is how a derived decoder knows whether to call a plain constructor or one that can refuse.

## Steps that each ask for the right thing

Each step says what it needs, and only then gives the next one. With `Setting`, `Host` and `Port` from
[section 3](path-dependent-type.md#3-a-result-that-depends-on-the-argument):

```scala
sealed trait Step
final class Ask(val setting: Setting)(val next: setting.Value => Step) extends Step
final class Done(val result: String)                                   extends Step

val connect: Step = Ask(Host)(host => Ask(Port)(port => Done(s"$host, then port ${port + 1}")))

def answer(step: Step, texts: List[String]): Either[String, String] = (step, texts) match {
  case (done: Done, _)           => Right(done.result)
  case (ask: Ask, text :: others) => answer(ask.next(ask.setting.read(text)), others)
  case (_: Ask, Nil)             => Left("an answer is missing")
}

val connected = answer(connect, List("localhost", "8080"))
```

`port` is an `Int` and `host` a `String`, without a cast. In `answer`, the name in the pattern, `ask`, is a **stable
path**: that is why `ask.setting.read` fits `ask.next`.

Useful for: a login with several steps, a setup wizard, a chat bot.

From: [`Method`](https://github.com/kubuszok/hearth/blob/0.4.7/hearth/src/main/scala/hearth/typed/Methods.scala) in
Hearth, where calling a method goes from the instance to the type arguments, to the values, to the result.

## Ask an object what more it can do

```scala
trait Store {
  def load(id: Long): String
  def locking: Option[LockingStore] = None
}

trait LockingStore extends Store {
  type Held
  def lock(id: Long): Held
  def save(held: Held, text: String): String
  final override def locking: Option[LockingStore] = Some(this)
}

def rename(store: Store, id: Long, name: String): String = store.locking match {
  case Some(store) => store.save(store.lock(id), name)
  case None        => "this store is read-only"
}
```

This replaces `store.isInstanceOf[LockingStore]`. A wrapper around a store, for logging or caching, can pass the answer
on, which a type test would miss. For type parameters it is also safer, because those are gone when the program runs.

Useful for: optional features of a database, a payment provider or an identity provider.

From: `IsCollectionOf.asMap` in Hearth: a map is a collection that can also give you keys and values.

## Plugins that can only answer the one who asked

```scala
final class Checkout(val total: Long) {
  final class Discount private[Checkout] (val name: String, val amount: Long)

  def discount(name: String, percent: Int): Discount = Discount(name, total * percent / 100)
  def pay(discounts: List[Discount]): Long           = total - discounts.map(_.amount).sum
}

trait DiscountPlugin {
  def discounts(checkout: Checkout): List[checkout.Discount]
}

object Loyalty extends DiscountPlugin {
  def discounts(checkout: Checkout): List[checkout.Discount] = List(checkout.discount("loyalty", 10))
}

val small = Checkout(1000L)
val large = Checkout(90000L)

val paid  = small.pay(Loyalty.discounts(small))
val fraud = small.pay(Loyalty.discounts(large)) // does not compile: Found: List[large.Discount], Required: List[small.Discount]
```

A plugin cannot keep a discount and hand it to another checkout.

From:
[`StandardMacroExtension`](https://github.com/kubuszok/hearth/blob/0.4.7/hearth/src/main/scala/hearth/MacroExtension.scala)
in Hearth. Plugins are found on the classpath, and each gets the context (`ctx`) whose types it must use. Adding
`kindlings-iron-integration` to the build is enough to make every Kindlings codec understand iron.

## Rules in order, and a reason from each that did not fit

```scala
enum Attempt[+A] {
  case Matched(result: A)
  case Skipped(reason: () => String)
}

final class Rule[In, Out](val name: String)(val attempt: In => Attempt[Out])

def firstMatch[In, Out](rules: List[Rule[In, Out]])(input: In): Either[List[String], Out] = {
  @scala.annotation.tailrec
  def next(left: List[Rule[In, Out]], skipped: List[(String, () => String)]): Either[List[String], Out] =
    left match {
      case Nil            => Left(skipped.reverse.map((name, reason) => s"$name: ${reason()}"))
      case rule :: others =>
        rule.attempt(input) match {
          case Attempt.Matched(result) => Right(result)
          case Attempt.Skipped(reason) => next(others, (rule.name, reason) :: skipped)
        }
    }

  next(rules, Nil)
}

final case class LoginOptions(hasKey: Boolean, hasSecret: Boolean, supported: Set[String])

def method(name: String, missing: String)(ready: LoginOptions => Boolean): Rule[LoginOptions, String] =
  Rule(name) { options =>
    if (!options.supported.contains(name))
      Attempt.Skipped(() => s"the server supports ${options.supported.mkString(", ")}")
    else if (!ready(options)) Attempt.Skipped(() => missing)
    else Attempt.Matched(name)
  }

val loginMethods = List(
  method("private_key_jwt", "no key is set")(_.hasKey),
  method("client_secret_basic", "no secret is set")(_.hasSecret)
)

val chosen  = firstMatch(loginMethods)(LoginOptions(true, true, Set("client_secret_basic")))
val nothing = firstMatch(loginMethods)(LoginOptions(false, true, Set("private_key_jwt")))
```

`nothing` is a `Left` that explains itself: `private_key_jwt: no key is set` and `client_secret_basic: the server
supports private_key_jwt`. The reasons are functions, so their text is only built when nothing matched.

Useful for: choosing a login method, a payment route or a parser. It replaces a long `if`/`else` that ends in "not
supported".

From: [`Rules`](https://github.com/kubuszok/hearth/blob/0.4.7/hearth/src/main/scala/hearth/std/Rules.scala) and
`ProviderResult` in Hearth. Kindlings has one rule per kind of type: value types, options, maps, case classes and so on.

## A derived instance that never competes with yours

```scala
import scala.compiletime.summonFrom

trait Printer[A] {
  def print(value: A): String
}

trait DerivedPrinter[A] extends Printer[A]

object DerivedPrinter {
  given derived: [A] => DerivedPrinter[A] = value => s"derived: $value"
}

inline def printerOf[A]: Printer[A] = summonFrom {
  case own: Printer[A]            => own
  case derived: DerivedPrinter[A] => derived
}

given Printer[Boolean] = value => if (value) "yes" else "no"

val own     = printerOf[Boolean].print(true)
val derived = printerOf[Int].print(1)
```

The derived one has a type of its own, a subtype. A search for `Printer[Int]` does not look into `DerivedPrinter`, so it
finds only what someone wrote. The library can then tell the two apart, and yours always wins.

From:
[`KindlingsJsonValueCodec`](https://github.com/kubuszok/kindlings/blob/0.4.2/jsoniter-derivation/src/main/scala/hearth/kindlings/jsoniterderivation/KindlingsJsonValueCodec.scala),
which extends jsoniter's `JsonValueCodec`.

## How Kindlings understands `ClientId`

This is path-dependent types used backwards. `ClientId` is short for `ClientId.T`, and Kindlings starts from that type:

1. The type belongs to a path, the object `ClientId`. It looks that object up.
2. It checks that the object extends iron's `RefinedType` or `RefinedSubtype`.
3. It looks for the method `either`, and accepts it only if its result is `Either[String, ClientId.T]`. That proves that
   the type is the object's `T`, and not another type inside it.
4. The codec then calls `ClientId.either` for every value it reads.

So a rule that is written once, in the object, is found from the type alone. The code is
[`IsValueTypeProviderForIron`](https://github.com/kubuszok/kindlings/blob/0.4.2/iron-integration/src/main/scala/hearth/kindlings/ironintegration/internal/compiletime/IsValueTypeProviderForIron.scala).

## Smaller ideas

| Idea | In Hearth and Kindlings | Where it helps |
|---|---|---|
| Compare with the original | Kindlings runs the test suites of circe, jsoniter and others on its own codecs | replacing any library or service: same input to both, compare the output |
| List the differences you accept | each known difference is documented, and the test expects exactly those | the same |
| Do not guess | an annotation that cannot be read, or two instances that both fit, is an error since 0.4.2 | configuration: refuse a value you do not understand |
| A cheap check first | `mightMatch` rules out most types before the slow search | expensive rules, such as those that call a database |
| Say who answered | a match remembers which plugin gave it (`ProviderProvenance`) | logs, when several plugins could have answered |

## What it costs them

Both libraries still use `asInstanceOf` in places. Once a type is hidden, the compiler cannot see that two hidden types
are the same, even when the author can. Keep such casts inside one small method, with a check before it, as in
[section 5](path-dependent-type.md#5-a-map-with-a-different-type-for-each-key).

## Which to try first

**The rules with reasons** and **asking an object what more it can do** need no advanced types and fit most
applications. Hidden types and the changing `Result` are for libraries: use them only when a plain type parameter gets
in the way.
