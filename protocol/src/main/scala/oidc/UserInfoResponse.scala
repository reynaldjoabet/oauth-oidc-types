package oidc

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

// OpenID Connect Core 1.0.

/** The answer of the UserInfo endpoint (section 5.3.2). The client must check that `sub` is the one of the ID token. */
final case class UserInfoResponse(sub: SubjectIdentifier, claims: StandardClaims) derives CanEqual

object UserInfoResponse {
  private final case class SubjectOnly(sub: SubjectIdentifier)
  private given JsonValueCodec[SubjectOnly] = JsonCodecMaker.make(JsonCodecs.config)

  given JsonValueCodec[UserInfoResponse] =
    JsonCodecs.merged[SubjectOnly, StandardClaims, UserInfoResponse]((subject, claims) =>
      UserInfoResponse(subject.sub, claims)
    )(response => (SubjectOnly(response.sub), response.claims))
}
