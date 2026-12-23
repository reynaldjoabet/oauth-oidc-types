package oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import io.github.iltotore.iron.*
import io.github.iltotore.iron.jsoniter.given

// RFC 9728, OAuth 2.0 Protected Resource Metadata.

/** What an API says about itself at `/.well-known/oauth-protected-resource` (section 2). The client must check that
  * `resource` is the one it asked for (section 3.3).
  */
final case class ProtectedResourceMetadata(
    resource: ResourceUri,
    authorizationServers: Option[List[Issuer]] = None,
    jwksUri: Option[HttpsUrl] = None,
    scopesSupported: Option[List[ScopeToken]] = None,
    // An empty list means that bearer tokens are not supported
    bearerMethodsSupported: Option[List[BearerMethod]] = None,
    resourceSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    resourceName: Option[DisplayText] = None,
    resourceDocumentation: Option[WebUrl] = None,
    resourcePolicyUri: Option[WebUrl] = None,
    resourceTosUri: Option[WebUrl] = None,
    tlsClientCertificateBoundAccessTokens: Option[Boolean] = None,
    authorizationDetailsTypesSupported: Option[List[AuthorizationDetailType]] = None,
    dpopSigningAlgValuesSupported: Option[List[JwsAlgorithm]] = None,
    dpopBoundAccessTokensRequired: Option[Boolean] = None,
    signedMetadata: Option[SignedJwt] = None
) derives CanEqual

object ProtectedResourceMetadata {
  given JsonValueCodec[ProtectedResourceMetadata] = JsonCodecMaker.make(JsonCodecs.config)
}

/** How a bearer token can be sent to an API: one of the `bearer_methods_supported` (section 2). */
type BearerMethod = BearerMethod.T
object BearerMethod extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  val Header: BearerMethod = BearerMethod("header")
  val Body: BearerMethod   = BearerMethod("body")
  val Query: BearerMethod  = BearerMethod("query")
}

/** A name for people to read, such as `resource_name` or `client_name`. Another party can choose it, so escape it
  * before showing it on a page.
  */
type DisplayText = DisplayText.T
object DisplayText extends RefinedSubtype[String, NonEmpty] {
  given CanEqual[T, T] = CanEqual.derived
}
