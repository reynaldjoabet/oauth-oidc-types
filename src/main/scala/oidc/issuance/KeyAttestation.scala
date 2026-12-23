package oidc.issuance

import io.github.iltotore.iron.*
import oauth.*

/** A JWT in which the vendor of a wallet, or the hardware that holds the keys, says how well they are protected
  * (appendix D.1). It is in the `key_attestation` header of a [[CredentialRequestProof]], or is a proof itself. Then it
  * could be sent again while its nonce is valid, so it is not printed.
  */
final class KeyAttestation private (value: String :| JwtText) extends Credential[JwtText](value)
object KeyAttestation extends CredentialCompanion[KeyAttestation, JwtText](new KeyAttestation(_))
