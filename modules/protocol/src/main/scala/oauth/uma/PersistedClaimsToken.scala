package oauth.uma

import io.github.iltotore.iron.*
import oauth.*

/** A `pct` (User-Managed Access (UMA) 2.0 Grant section 3.3.5), with which a client need not send the same claims about
  * the user again.
  */
final class PersistedClaimsToken private (value: String :| VisibleAscii) extends Credential[VisibleAscii](value)
object PersistedClaimsToken extends CredentialCompanion[PersistedClaimsToken, VisibleAscii](new PersistedClaimsToken(_))
