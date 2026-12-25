# Path-dependent types: production examples

[Path-dependent types](path-dependent-type.md) explains the idea, and [the banking examples](path-dependent-type-banking.md) have more of the same kind.

## Trading: a price belongs to one instrument

Instruments differ in the smallest step of a price. A price that was checked for one is not valid for another:

```scala
final class Instrument(val symbol: String, tickSize: BigDecimal) {
  opaque type Price = BigDecimal

  def price(value: BigDecimal): Either[String, Price] =
    Either.cond(value > 0 && value % tickSize == 0, value, s"$symbol moves in steps of $tickSize")

  def buy(quantity: Long, limit: Price): String = s"buy $quantity $symbol at $limit"
}

val bond  = Instrument("BOND", BigDecimal("0.01"))
val share = Instrument("SHARE", BigDecimal("0.05"))

val bondOrder = bond.price(BigDecimal("99.99")).map(limit => bond.buy(10, limit))
bond.price(BigDecimal("99.99")).map(limit => share.buy(10, limit)) // does not compile: Found: bond.Price, Required: share.Price
```

## Software for several customers: ids stay with their tenant

```scala
final class Tenant(val name: String, invoices: Map[Long, String]) {
  final class InvoiceId private[Tenant] (val value: Long)

  def find(id: Long): Option[InvoiceId] = Option.when(invoices.contains(id))(InvoiceId(id))
  def download(id: InvoiceId): String   = invoices(id.value)
}

val acme   = Tenant("Acme", Map(1L -> "Acme's invoice"))
val globex = Tenant("Globex", Map(2L -> "Globex's invoice"))

val invoice = acme.find(1L).map(id => acme.download(id))
acme.find(1L).map(id => globex.download(id)) // does not compile: Found: acme.InvoiceId, Required: globex.InvoiceId
```

This helps in jobs that handle several tenants at once. It does not replace row-level security in the database.

## Encryption: decrypt with the key that encrypted

```scala
import java.nio.charset.StandardCharsets.UTF_8
import java.security.SecureRandom
import javax.crypto.{Cipher, KeyGenerator, SecretKey}
import javax.crypto.spec.GCMParameterSpec

final class DataKey(val id: String, key: SecretKey) {
  final class Encrypted private[DataKey] (val nonce: Array[Byte], val bytes: Array[Byte])

  def encrypt(text: String): Encrypted = {
    val nonce = new Array[Byte](12)
    SecureRandom().nextBytes(nonce) // a new one each time: AES-GCM is broken if one is used twice
    Encrypted(nonce, run(Cipher.ENCRYPT_MODE, nonce, text.getBytes(UTF_8)))
  }

  def decrypt(data: Encrypted): String = String(run(Cipher.DECRYPT_MODE, data.nonce, data.bytes), UTF_8)

  private def run(mode: Int, nonce: Array[Byte], input: Array[Byte]): Array[Byte] = {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(mode, key, GCMParameterSpec(128, nonce))
    cipher.doFinal(input)
  }
}

def newKey(id: String): DataKey = {
  val generator = KeyGenerator.getInstance("AES")
  generator.init(256)
  DataKey(id, generator.generateKey())
}

val medicalKey = newKey("medical")
val billingKey = newKey("billing")

val diagnosis = medicalKey.decrypt(medicalKey.encrypt("all good"))
billingKey.decrypt(medicalKey.encrypt("all good")) // does not compile: Found: medicalKey.Encrypted, Required: billingKey.Encrypted
```

AES-GCM would refuse the wrong key as well, but only when the program runs. When data is stored, store the `id` of the
key with it.

## Locks: change something only while its own lock is held

```scala
import java.util.concurrent.locks.ReentrantLock

final class Stock(val product: String, start: Int) {
  final class Held private[Stock] ()

  private val lock  = ReentrantLock()
  private var count = start

  def locked[A](work: Held => A): A = {
    lock.lock()
    try work(Held())
    finally lock.unlock()
  }

  def take(held: Held, wanted: Int): Boolean = {
    val enough = count >= wanted
    if (enough) count -= wanted
    enough
  }
}

val books = Stock("book", 3)
val pens  = Stock("pen", 5)

val taken = books.locked(held => books.take(held, 2))
books.locked(held => pens.take(held, 2)) // does not compile: Found: books.Held, Required: pens.Held
```

`Held` can still be kept in a variable and used after the lock was released, so do not let it leave the block.

## Database tables: a query uses its own columns

```scala
abstract class Table(val name: String) {
  final class Column private[Table] (val name: String)

  protected def column(name: String): Column = Column(name)

  def select(first: Column, others: Column*): String =
    s"SELECT ${(first +: others).map(_.name).mkString(", ")} FROM $name"
}

object Customers extends Table("customer") {
  val Id: Column    = column("id")
  val Email: Column = column("email")
}

object Orders extends Table("orders") {
  val Total: Column = column("total")
}

val emails = Customers.select(Customers.Id, Customers.Email)
Customers.select(Customers.Id, Orders.Total) // does not compile: Found: Orders.Column, Required: Customers.Column
```

## API clients: the response fits the request

One `call` for every endpoint, and the compiler knows what each one takes and returns:

```scala
trait Endpoint {
  type Request
  type Response
  def path: String
  def encode(request: Request): String
  def decode(body: String): Either[String, Response]
}

final case class Convert(from: String, to: String)

object GetRate extends Endpoint {
  type Request  = Convert
  type Response = BigDecimal
  val path                             = "/rates"
  def encode(request: Convert): String = s"${request.from}-${request.to}"

  def decode(body: String): Either[String, BigDecimal] =
    scala.util.Try(BigDecimal(body)).toOption.toRight("not a number")
}

object CountUsers extends Endpoint {
  type Request  = Unit
  type Response = Int
  val path                                      = "/users/count"
  def encode(request: Unit): String             = ""
  def decode(body: String): Either[String, Int] = body.toIntOption.toRight("not a number")
}

final class ApiClient(send: (String, String) => String) {
  def call(endpoint: Endpoint)(request: endpoint.Request): Either[String, endpoint.Response] =
    endpoint.decode(send(endpoint.path, endpoint.encode(request)))
}

val api = ApiClient((path, _) => if (path == "/rates") "1.08" else "42")

val rate: Either[String, BigDecimal] = api.call(GetRate)(Convert("EUR", "USD"))
val users: Either[String, Int]       = api.call(CountUsers)(())
api.call(GetRate)("EUR-USD") // does not compile: Found: String, Required: GetRate.Request
```

The timeouts, retries and logging of all calls are then in one place. The same shape works for jobs in a queue.

Where the request is `Unit`, as in `CountUsers`, Scala accepts any value and throws it away. The compiler option
`-Wvalue-discard` warns about that.
