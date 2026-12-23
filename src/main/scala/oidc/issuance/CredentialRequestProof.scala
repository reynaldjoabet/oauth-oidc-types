package oidc.issuance

import io.github.iltotore.iron.*
import oauth.*

/** A JWT with which a wallet proves that it has a key (appendix F.1). It could be sent again while its nonce is valid,
  * so it is not printed.
  */
final class CredentialRequestProof private (value: String :| JwtText) extends Credential[JwtText](value)
object CredentialRequestProof
    extends CredentialCompanion[CredentialRequestProof, JwtText](new CredentialRequestProof(_))
