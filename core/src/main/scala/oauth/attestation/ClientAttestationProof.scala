package oauth.attestation

import io.github.iltotore.iron.*
import oauth.*

/** The JWT in the `OAuth-Client-Attestation-PoP` header (section 5.1), signed by the client with the key of its
  * attestation. It could be sent again while it is valid, so it is not printed.
  */
final class ClientAttestationProof private (value: String :| JwtText) extends Credential[JwtText](value)
object ClientAttestationProof
    extends CredentialCompanion[ClientAttestationProof, JwtText](new ClientAttestationProof(_))
