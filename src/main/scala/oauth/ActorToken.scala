package oauth

/** The `actor_token` of a token exchange (RFC 8693 section 2.1): who acts for the subject. The type is required with
  * the token and must not be there without it.
  */
final case class ActorToken(actorToken: SecurityToken, actorTokenType: TokenTypeId) derives CanEqual

object ActorToken {
  given FormCodec[ActorToken] = FormCodec.derived
}
