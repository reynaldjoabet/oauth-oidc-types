# Where a refined type can be used as its underlying type

A `ClientId` is a `String` at run time. Whether the compiler lets you use it as one depends on how the type is defined,
and with iron the answer inside the companion object can be a surprise.

## An opaque type is transparent only in the scope that defines it

With iron, that scope is not the companion object. It is iron's own trait, shown here shortened (iron 3.4.1):

```scala
trait RefinedType[A, C] extends Refined[A, C] {
  override opaque type T = A :| C // only code in this trait sees that T is an A
}
```

A companion that extends the trait inherits `T`, but not the knowledge of what `T` is. To `object ClientId`, the type is
as closed as it is to everyone else, so its own methods need `.value` too:

```scala
type ClientId = ClientId.T
object ClientId extends RefinedType[String, Not[Blank]] {
  extension (id: ClientId) {
    def isUrl: Boolean = id.value.startsWith("https://") // id.startsWith(...) does not compile
  }
}
```

`.value` costs nothing at run time: it is an `inline` cast to the same `String`.

An opaque type written by hand is different. The type and its companion are then in the same scope, so the companion
sees the `String` without `.value`. But it has none of what iron adds: literals checked while compiling, `either` and
`option`, and the JSON codec that checks what it reads.

## This library uses `RefinedSubtype`

`RefinedSubtype` is opaque in the same way, but it has an upper bound that everyone can see:

```scala
trait RefinedSubtype[A, C] extends Refined[A, C] {
  override opaque type T <: A :| C = A :| C // everyone sees that a T is also an A
}
```

| | `RefinedType` | `RefinedSubtype` |
|---|---|---|
| Use the value as a `String` | with `.value`, also in the companion | directly, everywhere |
| Use a `String` as the value | no: `apply`, `either`, `option` or `assume` | the same |
| Use a `ClientId` as a `State` | refused | refused |
| Compare a `ClientId` with a `State` | refused | **compiles** |
| Compare two `ClientId`s | needs a `CanEqual[ClientId, ClientId]` | works |
| Add two numbers | refused | **compiles** |
| Print the value, as in `s"$id"` | **compiles** | **compiles** |

The rows about comparing are for code compiled with `-language:strictEquality`, as this library is.

The refined types here are client ids, URLs, scopes and the like, which go straight to HTTP and JSON libraries, so they
are `RefinedSubtype`s and need no `.value`. The most common mistake, passing one kind of value where another is
expected, is refused either way. Only a few of the types are numbers, such as seconds and lengths, and adding those does
no harm.

The price is that `issuer == clientId` compiles. Sometimes that is what you want: in a JWT that authenticates a client,
`iss` and `sub` are both the client id (OpenID Connect Core section 9). When it is a mistake, the compiler does not find
it.

## When `RefinedType` is the better choice

Use it in an application where a mix-up is expensive and the plain value is needed in few places: amounts of money,
rates, quantities, and the ids of accounts and orders. With a subtype, `amount + quantity` compiles. With a
`RefinedType` it does not, and the companion defines the operations that make sense. For examples, see
[Path-dependent types: banking examples](path-dependent-type-banking.md).

## Secrets are neither

Credentials are not refined types. A refined type prints its value, so tokens, codes and passwords are classes that
extend `Credential`, and their `.value` is an ordinary field.
