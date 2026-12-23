package oauth

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

// RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP). `jkt` is a [[JwkThumbprint]].

/** The JWT in the `DPoP` header (section 4.2). It could be sent again while it is valid, so it is not printed. */
final class DpopProof private (value: String :| CompactJws) extends Credential[CompactJws](value)
object DpopProof extends CredentialCompanion[DpopProof, CompactJws](new DpopProof(_))

/** The nonce a server asks to have in the next proof, in the `DPoP-Nonce` header (section 8.1). */
type DpopNonce = DpopNonce.T
object DpopNonce extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `ath`: the SHA-256 hash of the access token sent along with the proof (section 4.2). */
type AccessTokenHash = AccessTokenHash.T
object AccessTokenHash extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `htm`: the method of the request (section 4.2), a `token` of RFC 9110 section 5.6.2. Case-sensitive. */
type HttpMethod = HttpMethod.T
object HttpMethod
    extends RefinedSubtype[String, DescribedAs[Match["[A-Za-z0-9!#$%&'*+.^_`|~-]+"], "Should be an HTTP method"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `htu`: the URL of the request without query and fragment (section 4.2). */
type HttpTargetUri = HttpTargetUri.T
object HttpTargetUri extends RefinedSubtype[String, HttpTargetText] {
  given CanEqual[T, T] = CanEqual.derived
}
