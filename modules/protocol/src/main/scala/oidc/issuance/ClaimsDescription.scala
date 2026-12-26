package oidc.issuance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import oauth.*
import oauth.JsonCodecs.given

/** One of the `claims` of a credential (appendix B): in the metadata of the issuer, or in a request.
  *
  * @param path
  *   where the claim is in the credential. With `null` in it, it stands for the same claim in every item of a list
  *   (appendix C)
  * @param mandatory
  *   in metadata, whether the credential always has it; in a request, whether the wallet only wants the credential with
  *   it. When it is missing: false
  * @param display
  *   its name for people, in one or more languages. Only in metadata
  */
final case class ClaimsDescription(
    path: NonEmptyList[ClaimPathPart],
    mandatory: Option[Boolean] = None,
    display: Option[List[ClaimDisplay]] = None
) derives CanEqual

object ClaimsDescription {
  given JsonValueCodec[ClaimsDescription] = JsonCodecMaker.make(JsonCodecs.config)
}
