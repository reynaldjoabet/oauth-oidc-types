package oidc.issuance

import io.github.iltotore.iron.*
import oauth.*

/** A `pre-authorized_code` (section 4.1.1): whoever has it can get the credentials, unless a [[TransactionCodeValue]]
  * is needed as well. For one use, and only for a short time. The characters and the length are our own rule.
  */
final class PreAuthorizedCode private (value: String :| TokenText) extends Credential[TokenText](value)
object PreAuthorizedCode extends CredentialCompanion[PreAuthorizedCode, TokenText](new PreAuthorizedCode(_))
