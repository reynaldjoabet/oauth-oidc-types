package oauth.uma

import io.github.iltotore.iron.*
import oauth.*

/** A `ticket` (UMA 2.0 Grant section 3.2): stands for the permissions that a client asks for. The server gives a new
  * one with each answer. The characters and the length are our own rule.
  */
final class PermissionTicket private (value: String :| TokenText) extends Credential[TokenText](value)
object PermissionTicket extends CredentialCompanion[PermissionTicket, TokenText](new PermissionTicket(_))
