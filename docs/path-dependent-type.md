# Path-dependent types

A path-dependent type is a type that belongs to one particular value. It is written `value.Type`, and the value is the
**path**. `north.Account` and `south.Account` are different types if `north` and `south` are different values.

## What makes a type path-dependent

1. The type is declared **inside** a class, trait or object.
2. It is reached **through a value** of it: `north.Account`.
3. The value is **stable**: a `val`, an `object`, or a parameter. With a `var` the compiler could not know which value is
   meant.

| Written | Meaning |
|---|---|
| `north.Account` | an account of the bank `north` |
| `Bank#Account` | an account of any bank |
| `north.type` | the type that only the value `north` has |

## 1. A class inside a class

```scala
class Bank(name: String) {
  class Account(val owner: String)

  def open(owner: String): Account    = Account(owner)
  def close(account: Account): String = s"$name closed the account of ${account.owner}"
}

val north = Bank("North")
val south = Bank("South")

north.close(north.open("Ada"))
north.close(south.open("Bo")) // does not compile: Found: south.Account, Required: north.Account
```

For an account of any bank, use `Bank#Account`:

```scala
def ownerOf(account: Bank#Account): String = account.owner

ownerOf(south.open("Bo"))
```

## 2. The path must be stable

```scala
var current = Bank("Current")

val account: current.Account = current.open("Ada") // does not compile: current is not a valid type prefix
```

Give it a stable name first:

```scala
val bank = current

val opened: bank.Account = bank.open("Ada")
```

## 3. A result that depends on the argument

```scala
trait Setting {
  type Value
  def read(text: String): Value
}

object Port extends Setting {
  type Value = Int
  def read(text: String): Int = text.toInt
}

object Host extends Setting {
  type Value = String
  def read(text: String): String = text
}

def get(setting: Setting)(text: String): setting.Value = setting.read(text)

val port: Int    = get(Port)("8080")
val host: String = get(Host)("localhost")
```

There is one method and no cast, and the caller gets an `Int` or a `String`.

## 4. An argument that depends on another one

```scala
def show(setting: Setting, value: setting.Value): String = s"$setting = $value"

show(Port, 8080)
show(Port, "8080") // does not compile: Found: String, Required: Port.Value
```

The setting and its value always fit together.

## 5. A map with a different type for each key

```scala
class Settings private (values: Map[Setting, Any]) {
  def set(setting: Setting)(value: setting.Value): Settings = Settings(values.updated(setting, value))

  def get(setting: Setting): Option[setting.Value] = values.get(setting).map(_.asInstanceOf[setting.Value])
}

object Settings {
  val Empty: Settings = new Settings(Map.empty)

  private def apply(values: Map[Setting, Any]): Settings = new Settings(values)
}

val settings = Settings.Empty.set(Port)(8080).set(Host)("localhost")

val savedPort: Option[Int]    = settings.get(Port)
val savedHost: Option[String] = settings.get(Host)

settings.set(Port)("8080") // does not compile: Found: String, Required: Port.Value
```

The one cast is safe, because `set` is the only way in, and it checks the type of the value.

## 6. A function whose result type depends on its argument

A method can be turned into a function without losing this. The type of the function names its parameter:

```scala
val reader: (setting: Setting) => String => setting.Value = setting => text => setting.read(text)

val readPort: Int = reader(Port)("443")
```

## 7. A type that a given chooses

A `using` parameter is a stable value too, so the result can depend on which given the compiler finds:

```scala
trait Summary[A] {
  type Total
  def total(items: List[A]): Total
}

object Summary {
  given Summary[Int] {
    type Total = Long
    def total(items: List[Int]): Long = items.map(_.toLong).sum
  }

  given Summary[String] {
    type Total = String
    def total(items: List[String]): String = items.mkString
  }
}

def total[A](items: List[A])(using summary: Summary[A]): summary.Total = summary.total(items)

val sum: Long      = total(List(1, 2, 3))
val joined: String = total(List("a", "b"))
```

Libraries use this to compute one type from another. Scala's own `Mirror`, behind `derives`, works like this: its
`MirroredElemTypes` holds the types of the fields of a case class.

## 8. Ids that cannot be mixed up

```scala
trait Id {
  opaque type T = Long

  def apply(value: Long): T = value

  extension (id: T) def value: Long = id
}

object UserId  extends Id
object OrderId extends Id

def cancel(order: OrderId.T): String = s"cancelled ${order.value}"

cancel(OrderId(7))
cancel(UserId(7)) // does not compile: Found: UserId.T, Required: OrderId.T
```

`T` is declared once, but each object has its own. `opaque` is needed as well: with `type T = Long`, both would only be
other names for `Long`, and the last line would compile.

## 9. iron

iron (3.4.1) works like the example before. This is the part that matters, shortened:

```scala ignore
trait RefinedType[A, C] extends Refined[A, C] {
  override opaque type T = A :| C
}

trait RefinedSubtype[A, C] extends Refined[A, C] {
  override opaque type T <: A :| C = A :| C
}
```

Every object that extends one of them gets a type of its own, even if the rule is the same:

```scala
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

type Cents = Cents.T
object Cents extends RefinedType[Long, Positive0]

type Points = Points.T
object Points extends RefinedType[Long, Positive0]

val price: Cents = Cents(500L)
val wrong: Cents = Points(500L) // does not compile: Found: Points.T, Required: Cents
```

`type Cents = Cents.T` only gives the path-dependent type a shorter name.

A plain `:|` is not path-dependent, so nothing keeps these two apart:

```scala
type Euros  = Long :| Positive0
type Metres = Long :| Positive0

val distance: Metres = 5L
val amount: Euros    = distance
```

## 10. In this library

Every refined type here is made like that:

```scala
import oauth.{ClientId, State}

val clientId: ClientId = ClientId("web-app")
val state: State       = ClientId("web-app") // does not compile: Found: ClientId.T, Required: State
val text: String       = clientId
```

`ClientId` and `State` are both text, but one cannot be used as the other. The last line compiles because they are
`RefinedSubtype`s: their `T` has an upper bound (`<:`), so each is also a `String`. See
[refined-types.md](refined-types.md).

## Common mistakes

**The type gets lost.** With the wider type `Setting`, the compiler no longer knows which setting it is:

```scala
val known            = Port
val unknown: Setting = Port

val a: Int = known.read("1")
val b: Int = unknown.read("1") // does not compile: Found: unknown.Value, Required: Int
```

Leave the type out, or say what `Value` is:

```scala
val precise: Setting { type Value = Int } = Port

val c: Int = precise.read("1")
```

**Two values are two paths, even if they are equal.** The compiler compares the names, not what is in them:

```scala
def sameBank(first: Bank, second: Bank): String =
  first.close(second.open("Ada")) // does not compile: Found: second.Account, Required: first.Account
```

If it has to be the same one, say so with a singleton type:

```scala
def sameBankTwice(first: Bank, second: first.type): String = first.close(second.open("Ada"))

sameBankTwice(north, north)
```

## Type member or type parameter?

`Setting` could also have been `Setting[Value]`. Both work, and this is how to choose:

| Use | When |
|---|---|
| a type parameter, `List[A]` | the **user** of the type chooses it, and it should be visible everywhere |
| a type member, `setting.Value` | the **value** itself decides it, and most code does not need to name it |
| a class or opaque type inside another | things of one instance must not be mixed with those of another |
