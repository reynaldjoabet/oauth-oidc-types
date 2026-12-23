package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `naming_constraints` (section 6.2.2): the hosts that the entities below may have in their names. `excluded` wins
  * over `permitted`.
  */
final case class NamingConstraints(
    permitted: Option[List[DomainConstraint]] = None,
    excluded: Option[List[DomainConstraint]] = None
) derives CanEqual

object NamingConstraints {
  given JsonValueCodec[NamingConstraints] = JsonCodecMaker.make(JsonCodecs.config)
}
