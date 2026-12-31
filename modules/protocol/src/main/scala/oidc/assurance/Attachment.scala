package oidc.assurance

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** A file that belongs to a piece of evidence, such as a scan (OpenID Attachments section 4). */
enum Attachment derives CanEqual {

  /** The file is in the JSON (section 4.1).
    *
    * @param contentType
    *   its media type, such as `image/png`. Not `multipart` or `message`
    */
  case Embedded(
      contentType: String,
      content: Base64,
      desc: Option[String] = None,
      attachmentType: Option[AssuranceIdentifier] = None
  )

  /** The file is at a URL (section 4.2). The client must check its digest, and must not use it if that is wrong.
    *
    * @param accessToken
    *   for getting the file. When it is missing, the access token of the UserInfo request is used
    * @param exp
    *   when the file can no longer be had
    */
  case External(
      url: HttpsUrl,
      digest: AttachmentDigest,
      desc: Option[String] = None,
      attachmentType: Option[AssuranceIdentifier] = None,
      accessToken: Option[AccessToken] = None,
      exp: Option[Instant] = None
  )
}

object Attachment {
  private final case class Members(
      desc: Option[String] = None,
      @named("type") attachmentType: Option[AssuranceIdentifier] = None,
      contentType: Option[String] = None,
      content: Option[Base64] = None,
      url: Option[HttpsUrl] = None,
      accessToken: Option[AccessToken] = None,
      exp: Option[Instant] = None,
      digest: Option[AttachmentDigest] = None
  )
  private given JsonValueCodec[Members] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[Attachment] = JsonCodecs.checked[Members, Attachment] { found =>
    (found.contentType, found.content, found.url, found.digest, found.accessToken, found.exp) match {
      case (Some(contentType), Some(content), None, None, None, None) =>
        Right(Embedded(contentType, content, found.desc, found.attachmentType))
      case (None, None, Some(url), Some(digest), accessToken, exp) =>
        Right(External(url, digest, found.desc, found.attachmentType, accessToken, exp))
      case _ => Left("Should have either content_type and content, or url and digest")
    }
  } {
    case Embedded(contentType, content, desc, attachmentType) =>
      Members(desc, attachmentType, contentType = Some(contentType), content = Some(content))
    case External(url, digest, desc, attachmentType, accessToken, exp) =>
      Members(desc, attachmentType, url = Some(url), accessToken = accessToken, exp = exp, digest = Some(digest))
  }
}
