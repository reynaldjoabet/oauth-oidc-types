package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import java.time.Instant
import oauth.*
import oauth.JsonCodecs.given

/** When and why a key was revoked (section 8.7.2). */
final case class KeyRevocation(revokedAt: Instant, reason: Option[KeyRevocationReason] = None) derives CanEqual

object KeyRevocation {
  given JsonValueCodec[KeyRevocation] = JsonCodecMaker.make(JsonCodecs.config)
}
