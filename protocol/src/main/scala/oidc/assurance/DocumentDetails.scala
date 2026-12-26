package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `document_details` (section 5.4.4.2).
  *
  * @param detailType
  *   the kind of document, such as `idcard`
  * @param documentNumber
  *   the number of the document for its holder. It can stay the same when the document is renewed
  * @param serialNumber
  *   the number of this copy of it
  */
final case class DocumentDetails(
    @named("type") detailType: AssuranceIdentifier,
    documentNumber: Option[String] = None,
    serialNumber: Option[String] = None,
    dateOfIssuance: Option[EvidenceDate] = None,
    dateOfExpiry: Option[EvidenceDate] = None,
    issuer: Option[EvidenceSource] = None
) derives CanEqual

object DocumentDetails {
  given JsonValueCodec[DocumentDetails] = JsonCodecMaker.make(JsonCodecs.config)
}
