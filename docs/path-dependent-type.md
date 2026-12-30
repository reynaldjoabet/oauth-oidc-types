# Path-dependent types

A path-dependent type is a type that belongs to one particular value. It is written `value.Type`, and the value is the
**path**. `north.Account` and `south.Account` are different types if `north` and `south` are different values.

A **dependent type** is any type that depends on a value. A path-dependent type is the kind where that value is a path.

## Values and types

A program has two levels: values, such as `42`, and types, such as `Int`. Every value has a type. A function takes
something and gives something back, and each of the two can be on either level. That makes four kinds:

| Takes | Gives | Name | In Scala |
|---|---|---|---|
| a value | a value | an ordinary function | a method |
| a type | a value | a generic function (polymorphism) | a method with a type parameter |
| a type | a type | a type-level function; Haskell has type families | `List`, a type alias with a parameter, a match type |
| a value | a type | a **dependent type** | a path-dependent type |

### A value from a value

The result changes with the input, but its type is always the same:

```scala
def fee(cents: Long): Long = cents / 100

def isExpired(expiresAt: Long, now: Long): Boolean = now >= expiresAt

def greet(name: String): String = s"Hello, $name"
```

### A value from a type

The caller, or the compiler, chooses the type `A`. With a `given`, the type also decides what the method does:

```scala
def first[A](items: List[A]): Option[A] = items.headOption

// Which Ordering is used depends on A
def largest[A: Ordering](items: List[A]): A = items.max

// zero[Int] is 0, and zero[Double] is 0.0
def zero[A](using numbers: Numeric[A]): A = numbers.zero
```

### A type from a type

The compiler works these out, and nothing is left of them when the program runs:

```scala
// A type alias with a parameter: Result[Int] is Either[String, Int]
type Result[A] = Either[String, A]

// A match type: what is inside a container
type Element[C] = C match {
  case String    => Char
  case List[a]   => a
  case Option[a] => a
}

val letter: Element[String]    = 'a'
val number: Element[List[Int]] = 42

// Each request has its own type of response
final case class GetBalance(account: String)
final case class GetOwner(account: String)

type Response[Request] = Request match {
  case GetBalance => Long
  case GetOwner   => String
}

val balance: Response[GetBalance] = 12500L
val owner: Response[GetOwner]     = 1L // does not compile: it has to be a String
```

### A type from a value

The type of the result depends on which value was passed in:

```scala
// The account belongs to the bank that opened it
class Bank(val name: String) {
  class Account(val owner: String)
}

def open(bank: Bank, owner: String): bank.Account = bank.Account(owner)

val north = Bank("North")
val south = Bank("South")

val ada: north.Account = open(north, "Ada")
val bo: north.Account  = open(south, "Bo") // does not compile: it is a south.Account

// Each setting decides the type of its value
trait Setting {
  type Value
  def default: Value
}

object Port extends Setting { type Value = Int; def default: Int = 8080 }
object Host extends Setting { type Value = String; def default: String = "localhost" }

def read(setting: Setting): setting.Value = setting.default

val port: Int    = read(Port)
val host: String = read(Host)

// The result has the type that only this value has
def same(text: String): text.type = text

val code             = "abc"
val again: code.type = same(code)
```

### How to tell the last two apart

Look at what decides the type. In `Response[GetOwner]` it is a type, in square brackets. In `read(Port)` it is a value,
in round brackets.

### How far Scala goes

A type from a value is what this page is about. Scala has only a part of it: the type can depend on a stable value, such
as a `val` or a parameter, but not on any calculation. In a language with full dependent types, such as Idris, the type
of a list can contain its length, calculated by an ordinary function.

A literal can also be a type of its own: `"[a-z]+"` is a value, and in `Match["[a-z]+"]` it is a type. That is how iron
puts a rule into a type.

## What makes a type path-dependent

1. The type is declared **inside** a class, trait or object.
2. It is reached **through a value** of it: `north.Account`.
3. The value is **stable**: a `val`, an `object`, or a parameter. With a `var` the compiler could not know which value
   is meant.

| Written | Meaning |
|---|---|
| `north.Account` | an account of the bank `north` |
| `Bank#Account` | an account of any bank |
| `north.type` | the type that only the value `north` has |

## 1. A class inside a class

A class can have another class as a member. The inner class then belongs to the outer **object**, not
to the outer class:

```scala
class Foo {
  class Bar
}

val foo1 = Foo()
val foo2 = Foo()

val bar1: foo1.Bar = foo1.Bar()
val bar2: foo2.Bar = foo2.Bar()

val mixed: foo1.Bar = foo2.Bar() // does not compile: Found: foo2.Bar, Required: foo1.Bar
```

`Bar` is written once, but `foo1.Bar` and `foo2.Bar` are two types. Only the compiler sees the difference: when the
program runs, both objects have the same class, and `getClass.getName` gives `Foo$Bar` for each.

This is useful when the inner objects must stay with the outer one that made them:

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

A trait can have a **type member**, a type that each implementation fills in:

```scala
trait Input {
  type Output
  val value: Output
}

object Answer extends Input {
  type Output = Int
  val value: Int = 42
}

object Greeting extends Input {
  type Output = String
  val value: String = "hello"
}
```

The type of `value` is `Output`, so it is different for each `Input`. A method can use that in its result type. It is
then called a **dependent method**, because its result type depends on its argument:

```scala
def dependentFunc(i: Input): i.Output = i.value

val number: Int  = dependentFunc(Answer)
val text: String = dependentFunc(Greeting)

val wrong: String = dependentFunc(Answer) // does not compile: Found: Answer.Output, Required: String
```

A path-dependent type can also be the argument of another type, such as `List`:

```scala
def twice(i: Input): List[i.Output] = List(i.value, i.value)

val numbers: List[Int] = twice(Answer)
```

The same idea, for reading settings from text:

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

inline def get(setting: Setting)(text: String): setting.Value = setting.read(text)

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

inline def total[A](items: List[A])(using summary: Summary[A]): summary.Total = summary.total(items)

val sum: Long      = total(List(1, 2, 3))
val joined: String = total(List("a", "b"))
```

Libraries use this to compute one type from another. Scala's own `Mirror`, behind `derives`, works like this: its
`MirroredElemTypes` holds the types of the fields of a case class.

## 8. Ids that cannot be mixed up

```scala
trait Id {
  opaque type T = Long

  inline def apply(value: Long): T = value

  extension (id: T) inline def value: Long = id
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

## More uses

The idea is always the same: something that came from one value can only be used with that same value.

### Proof that something was checked

An index that was checked for one list cannot be used on another, so it is never out of range:

```scala
class Checked[A](items: Vector[A]) {
  opaque type Index = Int

  def index(i: Int): Option[Index] = Option.when(items.indices.contains(i))(i)
  def apply(i: Index): A           = items(i)
}

val names  = Checked(Vector("Ada", "Bo"))
val scores = Checked(Vector(10))

val second = names.index(1).map(i => names(i))
val mixed  = names.index(1).map(i => scores(i)) // does not compile: Found: names.Index, Required: scores.Index
```

### Things that belong to one transaction

```scala
class Transaction {
  class Row(val id: Long)

  def load(id: Long): Row    = Row(id)
  def save(row: Row): String = s"saved ${row.id}"
}

def transact[A](work: (tx: Transaction) => A): A = work(Transaction())

val saved = transact(tx => tx.save(tx.load(1L)))
val other = transact(tx => transact(other => other.save(tx.load(1L)))) // does not compile: Found: tx.Row, Required: other.Row
```

### Hiding what an implementation uses

Each storage has its own kind of connection, and code that uses a storage does not need to know which:

```scala
trait Storage {
  type Connection
  def connect(): Connection
  def load(connection: Connection, id: Long): String
}

object InMemory extends Storage {
  type Connection = Map[Long, String]
  def connect(): Connection                          = Map(1L -> "Ada")
  def load(connection: Connection, id: Long): String = connection.getOrElse(id, "unknown")
}

def firstUser(storage: Storage): String = storage.load(storage.connect(), 1L)

val user = firstUser(InMemory)
```

With a type parameter it would be `Storage[Connection]`, and all code in between would have to carry that parameter.

### Events with the right content

```scala
trait Event { type Payload }
object UserCreated  extends Event { type Payload = String }
object OrderShipped extends Event { type Payload = Long }

class Message(val event: Event)(val payload: event.Payload)

val shipped = Message(OrderShipped)(42L)
val invalid = Message(OrderShipped)("42") // does not compile: Found: String, Required: OrderShipped.Payload
```

### Macros

Every type of Scala's reflection API belongs to one `Quotes`, so parts of two different ones cannot be mixed:

```scala
import scala.quoted.*

def isLiteral(expr: Expr[Any])(using quotes: Quotes): Boolean = {
  import quotes.reflect.*
  val term: quotes.reflect.Term = expr.asTerm
  term match {
    case Literal(_) => true
    case _          => false
  }
}
```

## More examples

- [Banking](path-dependent-type-banking.md): money, exchange rates, accounts, approvals, refunds, webhooks, loans and more.
- [Other production code](path-dependent-type-production.md): trading, tenants, encryption, locks, database tables and API clients.
- [Ideas from Hearth and Kindlings](path-dependent-type-hearth-kindlings.md): what two macro libraries do with type members, in plain Scala.

Which one to start with:

| Mistake to prevent | Examples |
|---|---|
| using something of another customer or tenant | [accounts](path-dependent-type-banking.md#accounts-customers-can-only-pay-from-their-own), [open banking](path-dependent-type-banking.md#open-banking-read-only-what-the-customer-agreed-to), [loans](path-dependent-type-banking.md#loans-decide-with-the-report-of-the-same-applicant), [tenants](path-dependent-type-production.md#software-for-several-customers-ids-stay-with-their-tenant) |
| using a check or an approval for something else | [approvals](path-dependent-type-banking.md#approvals-for-one-payment-only), [sanctions lists](path-dependent-type-banking.md#sanctions-lists-a-check-counts-only-for-the-list-it-used), [trading](path-dependent-type-production.md#trading-a-price-belongs-to-one-instrument), [locks](path-dependent-type-production.md#locks-change-something-only-while-its-own-lock-is-held) |
| skipping a check | [webhooks](path-dependent-type-banking.md#webhooks-handle-only-messages-with-a-checked-signature), [bookkeeping](path-dependent-type-banking.md#bookkeeping-only-balanced-entries-and-in-the-right-month) |
| undoing something in the wrong place | [holds](path-dependent-type-banking.md#holds-release-money-only-where-it-was-reserved), [refunds](path-dependent-type-banking.md#refunds-only-for-the-payment-that-was-taken) |
| mixing values that look the same | [money](path-dependent-type-banking.md#money-never-add-euros-to-dollars), [funds](path-dependent-type-banking.md#funds-units-price-and-currency-fit-together), [encryption](path-dependent-type-production.md#encryption-decrypt-with-the-key-that-encrypted), [tables](path-dependent-type-production.md#database-tables-a-query-uses-its-own-columns) |
| repeating code for each kind of message | [payment methods](path-dependent-type-banking.md#payment-methods-each-with-its-own-details-and-receipt), [API clients](path-dependent-type-production.md#api-clients-the-response-fits-the-request) |

## iron or your own path-dependent type?

The examples `ada.OwnAccount`, `rent.Approval` and `EUR.T` are in [banking](path-dependent-type-banking.md), and `Instrument` is in
[production code](path-dependent-type-production.md).

| The rule is about | Use | Example |
|---|---|---|
| the value itself: not negative, not empty, a valid URL | iron | `Cents`, `ClientId` |
| which object it belongs to: this customer, this payment | your own class or opaque type inside that object | `ada.OwnAccount`, `rent.Approval` |
| both | an abstract class that extends iron's `RefinedType` | `EUR.T`, `USD.T` |

iron's rule has to be known while compiling. A rule that needs the data of one object, such as the price step of an
`Instrument`, needs your own type.

## When to make the methods inline

`inline` copies the body of a method to the place where it is called. The path-dependent types stay the same, and
mistakes are still refused. In the examples here, in [banking](path-dependent-type-banking.md) and in
[production code](path-dependent-type-production.md):

| Method | `inline`? | Why |
|---|---|---|
| `apply` and `value` of `Id` | yes | they only return their argument, so nothing is left to call |
| `get`, `total`, `pay` | yes | they only pass the call on |
| `plus` and `minus` of `Currency` | yes | one short line each |
| iron's own `apply` | it has to be | the compiler must see the `-1L` to refuse `EUR(-1L)` |
| `Rate.convert`, `DataKey.encrypt` | no | the body is long and would be copied to every call |
| `Settings.get`, `Stock.take`, `ApiClient.call` | no | they use private fields, which should stay inside the class |

- **Do not expect more speed from a short method.** The JVM inlines it by itself: `plus` took about 0.5 ns with and
  without `inline`.
- **An abstract method that is called through its trait gains nothing.** `setting.read` inside `get` could be any
  setting, so the methods that each `Setting`, `Rail` and `Endpoint` implements are ordinary ones.
- **An `inline` method cannot be overridden.**
- **Callers must be compiled again** when the body changes. In a published library, that is a reason to use an ordinary
  method.

## Common mistakes

**The type gets lost.** With the wider type `Setting`, the compiler no longer knows which setting it is:

```scala
val known            = Port
val unknown: Setting = Port

val knownResult: Int = known.read("1")
val unknownResult: Int = unknown.read("1") // does not compile: Found: unknown.Value, Required: Int
```

Leave the type out, or say what `Value` is:

```scala
val precise: Setting { type Value = Int } = Port

val preciseResult: Int = precise.read("1")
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

## When not to use them

- **Two values of the same kind have to work together**, such as two amounts of money. They need the same type.
- **The value comes out of a list or from JSON.** The path is lost there, and getting it back needs casts or checks.
- **A type parameter is enough.** It is easier to read, and so are its error messages.
