package oidc

import io.github.iltotore.iron.*
import oauth.*

// Values of OpenID Connect Discovery 1.0 and Dynamic Client Registration 1.0.

/** A `subject_type` (Core section 8). */
type SubjectType = SubjectType.T
object SubjectType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  // Every client gets the same `sub` for a user
  val Public: SubjectType = SubjectType("public")
  // Each client gets another one
  val Pairwise: SubjectType = SubjectType("pairwise")
}

/** An `application_type` (Registration section 2). */
type ApplicationType = ApplicationType.T
object ApplicationType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Web: ApplicationType    = ApplicationType("web")
  val Native: ApplicationType = ApplicationType("native")
}

/** One of the `claim_types_supported` (Core section 5.6). */
type ClaimType = ClaimType.T
object ClaimType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Normal: ClaimType      = ClaimType("normal")
  val Aggregated: ClaimType  = ClaimType("aggregated")
  val Distributed: ClaimType = ClaimType("distributed")
}
