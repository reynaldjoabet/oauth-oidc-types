package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given

// RFC 7519, JSON Web Token (JWT), and RFC 7515, JSON Web Signature (JWS). The hashes at the end are those of RFC 7638,
// RFC 8705 and RFC 9449, and what a token is bound to is defined by RFC 7800.

/** Bytes as base64url text (RFC 7515 section 2). Refusing the empty one is our own rule. */
type Base64Url = Base64Url.T
object Base64Url extends RefinedSubtype[String, Base64UrlText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The name of a claim (RFC 7519 section 2): any string. Refusing the empty one is our own rule. */
type ClaimName = ClaimName.T
object ClaimName extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `jti`, which names one token (RFC 7519 section 4.1.7). Case-sensitive. */
type JwtId = JwtId.T
object JwtId extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `iss` (RFC 7519 section 4.1.1). Not always an authorization server: in a client assertion it is the client id.
  * For an authorization server, see [[Issuer]].
  */
type TokenIssuer = TokenIssuer.T
object TokenIssuer extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `sub` (RFC 7519 section 4.1.2), unique for one issuer. Case-sensitive. */
type Subject = Subject.T
object Subject extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One recipient in an `aud` (RFC 7519 section 4.1.3). Case-sensitive. */
type AudienceMember = AudienceMember.T
object AudienceMember extends RefinedSubtype[String, StringOrUri] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An `aud` (RFC 7519 section 4.1.3): the recipients a token is meant for, at least one. In JSON it is an array, or a
  * single text when there is one.
  */
final case class Audience private (members: Set[AudienceMember]) derives CanEqual {
  def contains(member: AudienceMember): Boolean = members.contains(member)
}

object Audience {
  def apply(first: AudienceMember, others: AudienceMember*): Audience = new Audience(others.toSet + first)

  given JsonValueCodec[Audience] = new JsonValueCodec[Audience] {
    private val list: JsonValueCodec[List[AudienceMember]] = JsonCodecMaker.make

    def nullValue: Audience = null.asInstanceOf[Audience]

    def decodeValue(in: JsonReader, default: Audience): Audience = {
      val isText = in.isNextToken('"')
      in.rollbackToken()
      if (isText) AudienceMember.either(in.readString("")).fold(message => in.decodeError(message), Audience(_))
      else
        list.decodeValue(in, Nil) match {
          case Nil             => in.decodeError("Should name at least one audience")
          case first :: others => Audience(first, others*)
        }
    }

    def encodeValue(value: Audience, out: JsonWriter): Unit =
      value.members.toList.sorted[String] match {
        case only :: Nil => out.writeVal(only)
        case _           => list.encodeValue(value.members.toList.sortBy(member => member: String), out)
      }
  }
}

/** A signed JWT that is no credential, such as `signed_metadata` or a `software_statement`. Only its shape is checked,
  * not the signature.
  */
type SignedJwt = SignedJwt.T
object SignedJwt extends RefinedSubtype[String, CompactJws] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `kid`, which names a key (RFC 7517 section 4.5). Its structure is up to whoever made it. */
type KeyId = KeyId.T
object KeyId extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The SHA-256 thumbprint of a public key (RFC 7638), as in `jkt` and `dpop_jkt` (RFC 9449 sections 6.1 and 10). */
type JwkThumbprint = JwkThumbprint.T
object JwkThumbprint extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The SHA-256 thumbprint of a client certificate, `x5t#S256` (RFC 8705 section 3.1). */
type CertificateThumbprint = CertificateThumbprint.T
object CertificateThumbprint extends RefinedSubtype[String, Sha256Text] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `cnf` (RFC 7800 section 3.1): the key the holder of a token must prove to have.
  *
  * @param jkt
  *   the DPoP key (RFC 9449 section 6.1)
  * @param x5tS256
  *   the client certificate (RFC 8705 section 3.1)
  * @param jwk
  *   the public key itself (RFC 7800 section 3.2)
  */
final case class Confirmation(
    jkt: Option[JwkThumbprint] = None,
    @named("x5t#S256") x5tS256: Option[CertificateThumbprint] = None,
    jwk: Option[JsonObject] = None,
    kid: Option[KeyId] = None
) derives CanEqual

object Confirmation {
  given JsonValueCodec[Confirmation] = JsonCodecMaker.make(JsonCodecs.config)
}
