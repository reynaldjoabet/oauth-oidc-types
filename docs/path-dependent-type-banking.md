# Path-dependent types: banking examples

[Path-dependent types](path-dependent-type.md) explains the idea. They help wherever something belongs to one currency, customer, payment or ledger, and must not be used with another.

## Money: never add euros to dollars

```scala
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// amounts are in the smallest unit, such as cents
abstract class Currency(val code: String, val decimals: Int) extends RefinedType[Long, Positive0] {
  extension (amount: T) {
    inline def plus(other: T): T                  = assume(Math.addExact(amount.value, other.value))
    inline def minus(other: T): Either[String, T] = either(amount.value - other.value)
  }
}

object EUR extends Currency("EUR", 2)
object USD extends Currency("USD", 2)
object JPY extends Currency("JPY", 0)

val basket: EUR.T   = EUR(9900L)
val shipping: EUR.T = EUR(150L)
val dollars: USD.T  = USD(9900L)

basket.plus(shipping)
shipping.minus(basket) // Left: an amount is never negative
basket.plus(dollars) // does not compile: Found: USD.T, Required: EUR.T
EUR(-1L) // does not compile: Should be positive or zero
```

iron and the path-dependent type each do one half. iron checks the **value**: an amount is never negative. The path
checks **where it belongs**: `EUR.T` and `USD.T` are different types, although their rule is the same.

`EUR(9900L)` is checked while compiling. An amount that is only known when the program runs goes through
`EUR.either(cents)`.

For amounts in a single currency, a `RefinedType` such as [`Cents`](path-dependent-type.md#9-iron) is enough.

## Exchange rates: only in the right direction

```scala
import scala.math.BigDecimal.RoundingMode

class Rate[From <: Currency & Singleton, To <: Currency & Singleton](val from: From, val to: To)(rate: BigDecimal) {
  def convert(amount: from.T): Either[String, to.T] = {
    val units = BigDecimal(from.value(amount)) * rate * BigDecimal(10).pow(to.decimals - from.decimals)
    to.either(units.setScale(0, RoundingMode.HALF_EVEN).toLongExact)
  }
}

val euroToYen = Rate(EUR, JPY)(BigDecimal("160.25"))

val yen: Either[String, JPY.T] = euroToYen.convert(basket) // 99.00 EUR is 15865 JPY
euroToYen.convert(dollars) // does not compile: Found: USD.T, Required: euroToYen.from.T
```

`From` and `To` keep the exact currency. With only `val from: Currency`, even the euro amount would be refused, because
the compiler would no longer know that `from` is the euro.

## Accounts: customers can only pay from their own

```scala
final class CustomerSession(val customer: String, owners: Map[String, String]) {
  final class OwnAccount private[CustomerSession] (val iban: String)

  def ownAccount(iban: String): Option[OwnAccount] =
    Option.when(owners.get(iban).contains(customer))(OwnAccount(iban))

  def transfer(from: OwnAccount, toIban: String): String = s"$customer pays from ${from.iban} to $toIban"
}

val owners = Map("DE01" -> "ada", "FR02" -> "bo")
val ada    = CustomerSession("ada", owners)
val bo     = CustomerSession("bo", owners)

val paid = ada.ownAccount("DE01").map(own => ada.transfer(own, "FR02"))
ada.transfer("FR02", "DE01") // does not compile: Found: String, Required: ada.OwnAccount
bo.ownAccount("FR02").map(own => ada.transfer(own, "DE01")) // does not compile: Found: bo.OwnAccount, Required: ada.OwnAccount
```

Forgetting to check who owns an account is a common security hole. Here `transfer` cannot be called without that check.

## Approvals: for one payment only

```scala
final class Payment(val payee: String, val cents: Long) {
  final class Approval private[Payment] ()

  def approve(codeIsRight: Boolean): Option[Approval] = Option.when(codeIsRight)(Approval())
  def execute(approval: Approval): String             = s"paid $cents to $payee"
}

val rent    = Payment("Landlord", 90000)
val deposit = Payment("Someone else", 90000)

val executed = rent.approve(codeIsRight = true).map(rent.execute)
rent.approve(codeIsRight = true).map(approval => deposit.execute(approval)) // does not compile: Found: rent.Approval, Required: deposit.Approval
```

The European payments law PSD2 has the same idea, called dynamic linking: an approval belongs to one amount and
one payee.

## Payment methods: each with its own details and receipt

```scala
trait Rail {
  type Details
  type Receipt
  def send(details: Details, cents: Long): Receipt
}

final case class SepaDetails(iban: String, name: String)
final case class CardDetails(token: String)

object Sepa extends Rail {
  type Details = SepaDetails
  type Receipt = String // the end-to-end id
  def send(details: SepaDetails, cents: Long): String = s"E2E-${details.iban}"
}

object Card extends Rail {
  type Details = CardDetails
  type Receipt = Int // the approval code
  def send(details: CardDetails, cents: Long): Int = 123456
}

inline def pay(rail: Rail)(details: rail.Details, cents: Long): rail.Receipt = rail.send(details, cents)

val endToEndId: String = pay(Sepa)(SepaDetails("DE01", "Ada"), 5000)
val approvalCode: Int  = pay(Card)(CardDetails("tok_1"), 5000)
pay(Sepa)(CardDetails("tok_1"), 5000) // does not compile: Found: CardDetails, Required: Sepa.Details
```

## Ledgers: customer money stays apart from the company's

```scala
final class Ledger(val name: String) {
  final class Account private[Ledger] (val number: String)
  final case class Entry(debit: Account, credit: Account, cents: Long)

  def account(number: String): Account = Account(number)
}

val customers = Ledger("customer funds")
val company   = Ledger("company funds")

val entry = customers.Entry(customers.account("1000"), customers.account("2000"), 5000)
customers.Entry(customers.account("1000"), company.account("2000"), 5000) // does not compile: Found: company.Account, Required: customers.Account
```

## Holds: release money only where it was reserved

A hotel or a petrol station reserves an amount first and takes it later. The reservation belongs to one wallet:

```scala
final class Wallet(val id: String, start: EUR.T) {
  final class Hold private[Wallet] (val amount: EUR.T)

  private var free = start // in production, a row in the database

  def available: EUR.T = synchronized(free)

  def reserve(amount: EUR.T): Either[String, Hold] = synchronized {
    free.minus(amount).map { rest =>
      free = rest
      Hold(amount)
    }
  }

  def release(hold: Hold): Unit = synchronized { free = free.plus(hold.amount) }
}

val travel  = Wallet("travel", EUR(50000L))
val savings = Wallet("savings", EUR(10000L))

val hotel = travel.reserve(EUR(20000L))
hotel.foreach(hold => travel.release(hold))
hotel.foreach(hold => savings.release(hold)) // does not compile: Found: travel.Hold, Required: savings.Hold
```

The types do not stop the same hold from being released twice, which would create money. In production, delete the hold
and change the balance in one database transaction.

## Refunds: only for the payment that was taken

A refund needs a capture, which is money that was really taken, and it must be a capture of the same card payment:

```scala
final class CardPayment(val id: String, authorized: EUR.T) {
  final class Capture private[CardPayment] (val amount: EUR.T)

  def capture(amount: EUR.T): Either[String, Capture] = authorized.minus(amount).map(_ => Capture(amount))

  def refund(capture: Capture, amount: EUR.T): Either[String, String] =
    capture.amount.minus(amount).map(kept => s"$id: refunded ${amount.value} cents, kept ${kept.value}")
}

val shoes = CardPayment("shoes", EUR(8000L))
val phone = CardPayment("phone", EUR(60000L))

val refunded = shoes.capture(EUR(8000L)).flatMap(capture => shoes.refund(capture, EUR(3000L)))
shoes.capture(EUR(8000L)).flatMap(capture => phone.refund(capture, EUR(3000L))) // does not compile: Found: shoes.Capture, Required: phone.Capture
```

Several refunds of one capture must not be more than the capture together. That needs the sum from the database.

## Open banking: read only what the customer agreed to

A budgeting app may read some accounts of a customer, and only until the consent ends:

```scala
import java.time.Instant

final class Consent(val customer: String, ibans: Set[String], expiresAt: Instant) {
  final class Access private[Consent] (val iban: String)

  def access(iban: String, now: Instant): Option[Access] =
    Option.when(ibans.contains(iban) && now.isBefore(expiresAt))(Access(iban))

  def readBalance(access: Access): String = s"balance of ${access.iban} for $customer"
}

val today      = Instant.parse("2026-01-15T10:00:00Z")
val adaConsent = Consent("ada", Set("DE01"), Instant.parse("2026-04-01T00:00:00Z"))
val boConsent  = Consent("bo", Set("FR02"), Instant.parse("2026-04-01T00:00:00Z"))

val balance = adaConsent.access("DE01", today).map(access => adaConsent.readBalance(access))
boConsent.access("FR02", today).map(access => adaConsent.readBalance(access)) // does not compile: Found: boConsent.Access, Required: adaConsent.Access
```

Ask for a new `Access` for each request, and do not keep it. A consent can end or be withdrawn at any time.

## Webhooks: handle only messages with a checked signature

Each payment provider signs its messages with its own secret. `handle` takes only a message that this provider's secret
has verified:

```scala
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

def hmac(secret: Array[Byte], body: String): Array[Byte] = {
  val mac = Mac.getInstance("HmacSHA256")
  mac.init(SecretKeySpec(secret, "HmacSHA256"))
  mac.doFinal(body.getBytes(StandardCharsets.UTF_8))
}

final class Provider(val name: String, secret: Array[Byte]) {
  final class Verified private[Provider] (val body: String)

  // isEqual takes the same time for every wrong signature, so the time tells an attacker nothing
  def verify(body: String, signature: Array[Byte]): Option[Verified] =
    Option.when(MessageDigest.isEqual(hmac(secret, body), signature))(Verified(body))

  def handle(message: Verified): String = s"$name says ${message.body}"
}

val cardSecret = Array.fill[Byte](32)(1) // in production, from the configuration
val cards      = Provider("cards", cardSecret)
val transfers  = Provider("transfers", Array.fill[Byte](32)(2))

val handled = cards.verify("paid", hmac(cardSecret, "paid")).map(message => cards.handle(message))
val forged  = cards.verify("paid", Array.fill[Byte](32)(0)).map(message => cards.handle(message)) // None
cards.handle("paid") // does not compile: Found: String, Required: cards.Verified
cards.verify("paid", hmac(cardSecret, "paid")).map(message => transfers.handle(message)) // does not compile: Found: cards.Verified, Required: transfers.Verified
```

An old message with a right signature can be sent again. Store the ids of the messages that were handled.

## Sanctions lists: a check counts only for the list it used

Here the path is the version of the list. When a new list is loaded, the old results no longer fit:

```scala
final class SanctionsList(val version: String, blocked: Set[String]) {
  final class Cleared private[SanctionsList] (val payee: String)

  def screen(payee: String): Option[Cleared] = Option.when(!blocked.contains(payee))(Cleared(payee))

  def payOut(to: Cleared, amount: EUR.T): String = s"${amount.value} cents to ${to.payee}, checked with $version"
}

val monday  = SanctionsList("monday", Set("Mallory"))
val tuesday = SanctionsList("tuesday", Set("Mallory", "Trudy"))

val payout = monday.screen("Ada").map(cleared => monday.payOut(cleared, EUR(5000L)))
monday.screen("Trudy").map(cleared => tuesday.payOut(cleared, EUR(5000L))) // does not compile: Found: monday.Cleared, Required: tuesday.Cleared
```

Trudy was fine on Monday but is on Tuesday's list. The type makes the code check again. Real screening compares similar
names too, not only equal ones.

## Bookkeeping: only balanced entries, and in the right month

```scala
final case class Line(account: String, debit: EUR.T, credit: EUR.T)

final class Journal(val month: String) {
  final class Balanced private[Journal] (val lines: List[Line])

  def check(lines: List[Line]): Either[String, Balanced] = {
    val debit  = lines.map(_.debit).foldLeft(EUR(0L))((sum, next) => sum.plus(next))
    val credit = lines.map(_.credit).foldLeft(EUR(0L))((sum, next) => sum.plus(next))
    Either.cond(lines.nonEmpty && debit.value == credit.value, Balanced(lines), "debit and credit differ")
  }

  def post(entry: Balanced): String = s"$month: ${entry.lines.size} lines"
}

val january  = Journal("January")
val february = Journal("February")

val sale = List(Line("bank", EUR(9900L), EUR(0L)), Line("sales", EUR(0L), EUR(9900L)))

val posted     = january.check(sale).map(entry => january.post(entry))
val unbalanced = january.check(sale.take(1)) // Left(debit and credit differ)
january.post(sale) // does not compile: Found: List[Line], Required: january.Balanced
january.check(sale).map(entry => february.post(entry)) // does not compile: Found: january.Balanced, Required: february.Balanced
```

## Loans: decide with the report of the same applicant

```scala
final class LoanApplication(val applicant: String, val amount: EUR.T) {
  final class CreditReport private[LoanApplication] (val score: Int)

  def requestReport(scoreOf: String => Int): CreditReport = CreditReport(scoreOf(applicant))

  def decide(report: CreditReport): String =
    if (report.score >= 600) s"$applicant gets ${amount.value} cents" else s"a person looks at $applicant's application"
}

val scoreOf    = Map("ada" -> 720, "bo" -> 480)
val adaRequest = LoanApplication("ada", EUR(500000L))
val boRequest  = LoanApplication("bo", EUR(900000L))

val decision = adaRequest.decide(adaRequest.requestReport(scoreOf))
boRequest.decide(adaRequest.requestReport(scoreOf)) // does not compile: Found: adaRequest.CreditReport, Required: boRequest.CreditReport
```

The mistake is easy to make in a job that works through many applications at once.

## Funds: units, price and currency fit together

A path can have more than one step. A fund has its own kind of units, and it also has a currency, so its price has the
type `fund.currency.T`:

```scala
// units are counted in thousandths, because funds sell parts of a unit
abstract class Fund(val name: String) extends RefinedType[Long, Positive0] {
  val currency: Currency

  def worth(units: T, unitPrice: currency.T): Either[String, currency.T] = {
    val exact = BigDecimal(units.value) * BigDecimal(currency.value(unitPrice)) / 1000
    currency.either(exact.setScale(0, RoundingMode.HALF_EVEN).toLongExact)
  }
}

object EuropeFund extends Fund("Europe") { val currency: EUR.type = EUR }
object AmericaFund extends Fund("America") { val currency: USD.type = USD }

val units = EuropeFund(2500L) // 2.5 units

val worth: Either[String, EUR.T] = EuropeFund.worth(units, EUR(10000L)) // 250.00 EUR
AmericaFund.worth(units, USD(10000L)) // does not compile: Found: EuropeFund.T, Required: AmericaFund.T
EuropeFund.worth(units, USD(10000L)) // does not compile: Found: USD.T, Required: EuropeFund.currency.T
```

`val currency: EUR.type` matters. With `val currency: Currency`, the compiler would forget which currency it is, and
`EUR(10000L)` would be refused.

## What they do not protect

- **Only the code of one running program is checked.** After a database, a queue or JSON, the path is gone. Store the
  currency, the payment id and the owner as well, and check them again after reading.
- **Something can still be used twice**, such as an approval. That needs a check in the database.
- **A currency that is only known at run time**, because a customer chooses it, needs a `match` on its code first.
