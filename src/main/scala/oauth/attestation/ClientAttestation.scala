package oauth.attestation

import io.github.iltotore.iron.*
import oauth.*

/** The JWT in the `OAuth-Client-Attestation` header (section 4), signed by the vendor of the client. Useless without
  * its key, but it says a lot about the device, so it is not printed.
  */
final class ClientAttestation private (value: String :| JwtText) extends Credential[JwtText](value)
object ClientAttestation extends CredentialCompanion[ClientAttestation, JwtText](new ClientAttestation(_))
