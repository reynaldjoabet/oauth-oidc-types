package oauth.attestation

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// OAuth 2.0 Attestation-Based Client Authentication, draft 12. It is not final, so its names can still change.
//
// An app that runs on many devices cannot keep a secret of its own. Instead, a server of its vendor confirms that a key
// belongs to a genuine copy of the app: the client attestation. The app sends it with a proof of that key:
//
//   OAuth-Client-Attestation       the ClientAttestation
//   OAuth-Client-Attestation-PoP   the ClientAttestationProof, or a DPoP proof with the same key instead
//
// A server can ask for its own challenge in the proof. It sends one in the header OAuth-Client-Attestation-Challenge,
// or from its challenge endpoint.

/** A challenge that the next proof must contain (section 6). It travels in a header, so it is ASCII without spaces:
  * that is our own rule.
  */
type AttestationChallenge = AttestationChallenge.T
object AttestationChallenge extends RefinedSubtype[String, MaxLength[4000] & UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One of the `client_attestation_pop_methods_supported` (section 7.6): how a client proves the key. */
type AttestationProofMethod = AttestationProofMethod.T
object AttestationProofMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** With a [[ClientAttestationProof]]. */
  val AttestationPopJwt: AttestationProofMethod = AttestationProofMethod("attestation_pop_jwt")

  /** With an [[oauth.dpop.DpopProof]] that uses the key of the attestation. */
  val DpopCombined: AttestationProofMethod = AttestationProofMethod("dpop_combined")

  /** The client may leave the attestation out. */
  val NotRequired: AttestationProofMethod = AttestationProofMethod("none")
}
