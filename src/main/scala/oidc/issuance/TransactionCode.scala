package oidc.issuance

import io.github.iltotore.iron.*
import oauth.*

/** A `tx_code` (section 6.1), which the user got in another way, such as by e-mail, and types into the wallet. It makes
  * a stolen [[PreAuthorizedCode]] useless. The characters and the length are our own rule.
  */
final class TransactionCode private (value: String :| PasswordText) extends Credential[PasswordText](value)
object TransactionCode extends CredentialCompanion[TransactionCode, PasswordText](new TransactionCode(_))
