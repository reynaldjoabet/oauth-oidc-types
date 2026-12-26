package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import oauth.*

// The names that the JSON objects of this package use as keys.
private[federation] object FederationKeys {
  given JsonKeyCodec[EntityType]     = JsonCodecs.key(EntityType.either)
  given JsonKeyCodec[TrustMarkType]  = JsonCodecs.key(TrustMarkType.either)
  given JsonKeyCodec[PolicyOperator] = JsonCodecs.key(PolicyOperator.either)
}
