package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*
import oauth.JsonCodecs.given

/** One of the `claims` of a credential (appendix B): in the metadata of the issuer, or in a request.
  *
  * @param path
  *   where the claim is in the credential
  * @param mandatory
  *   in metadata, whether the credential always has it; in a request, whether the wallet only wants the credential with
  *   it. When it is missing: false
  * @param display
  *   its name for people, in one or more languages. Only in metadata
  */
final case class ClaimDescription(
    path: NonEmptyList[ClaimPathPart],
    mandatory: Option[Boolean] = None,
    display: Option[List[DisplayName]] = None
) derives CanEqual

object ClaimDescription {
  given JsonValueCodec[ClaimDescription] = JsonCodecMaker.make(JsonCodecs.config)
}
