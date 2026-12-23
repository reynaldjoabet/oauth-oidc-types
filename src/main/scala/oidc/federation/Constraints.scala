package oidc.federation

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.jsoniter.given
import oauth.*

/** The `constraints` for the entities below (section 6.2).
  *
  * @param maxPathLength
  *   when it is missing, there may be any number of entities in between
  * @param allowedEntityTypes
  *   never has `federation_entity`, which is always allowed. An empty list allows only that one, and when it is
  *   missing, all are allowed
  */
final case class Constraints(
    maxPathLength: Option[PathLength] = None,
    namingConstraints: Option[NamingConstraints] = None,
    allowedEntityTypes: Option[List[EntityType]] = None
) derives CanEqual

object Constraints {
  given JsonValueCodec[Constraints] = JsonCodecMaker.make(JsonCodecs.config)
}
