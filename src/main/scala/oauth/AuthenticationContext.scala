package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// How the user signed in. The claims come from OpenID Connect, and RFC 9068 and RFC 9470 use them in access tokens.

/** An authentication context class, `acr` (OpenID Connect Core section 2). It has no white space, because `acr_values`
  * is a list separated by spaces (section 3.1.2.1).
  */
type Acr = Acr.T
object Acr extends RefinedSubtype[String, DescribedAs[Match["\\S+"], "Should not be empty or contain white space"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An authentication method, one of the `amr` (OpenID Connect Core section 2; RFC 8176). IANA keeps the list. */
type Amr = Amr.T
object Amr extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived

  // RFC 8176 section 2
  val Face: Amr              = Amr("face")
  val Fingerprint: Amr       = Amr("fpt")
  val Location: Amr          = Amr("geo")
  val HardwareKey: Amr       = Amr("hwk")
  val Iris: Amr              = Amr("iris")
  val KnowledgeQuestion: Amr = Amr("kba")
  val MultipleChannels: Amr  = Amr("mca")
  val MultipleFactors: Amr   = Amr("mfa")
  val OneTimePassword: Amr   = Amr("otp")
  val Pin: Amr               = Amr("pin")
  val Password: Amr          = Amr("pwd")
  val RiskBased: Amr         = Amr("rba")
  val Retina: Amr            = Amr("retina")
  val SmartCard: Amr         = Amr("sc")
  val Sms: Amr               = Amr("sms")
  val SoftwareKey: Amr       = Amr("swk")
  val Telephone: Amr         = Amr("tel")
  val UserPresence: Amr      = Amr("user")
  val Voice: Amr             = Amr("vbm")
  val WindowsIntegrated: Amr = Amr("wia")
}
