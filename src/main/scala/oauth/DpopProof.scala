package oauth

import io.github.iltotore.iron.*

// RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP).

/** The JWT in the `DPoP` header (section 4.2). It could be sent again while it is valid, so it is not printed. */
final class DpopProof private (value: String :| CompactJws) extends Credential[CompactJws](value)
object DpopProof extends CredentialCompanion[DpopProof, CompactJws](new DpopProof(_))
