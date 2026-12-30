package oidc.ciba

import oauth.*
import oidc.{IdToken, LoginHint}

// OpenID Connect Client-Initiated Backchannel Authentication Flow (CIBA) Core 1.0: the user signs in on another device
// than the one the client runs on.

/** Who should sign in (section 7.1). A request has exactly one of the three. */
enum UserHint derives CanEqual {

  /** Such as an e-mail address or a phone number. */
  case ByLoginHint(loginHint: LoginHint)

  /** An earlier ID token of the user. It must be signed, and no longer encrypted. */
  case ByIdToken(idTokenHint: IdToken)

  case ByLoginHintToken(loginHintToken: LoginHintToken)
}

object UserHint {
  private val byLoginHint: FormCodec[ByLoginHint]           = FormCodec.derived
  private val byIdToken: FormCodec[ByIdToken]               = FormCodec.derived
  private val byLoginHintToken: FormCodec[ByLoginHintToken] = FormCodec.derived

  given FormCodec[UserHint] = {
    val hintCodecs: List[FormCodec[? <: UserHint]] = List(byLoginHint, byIdToken, byLoginHintToken)
    FormCodec[UserHint](hintCodecs.flatMap(_.names).toSet) { parameters =>
      hintCodecs.filter(_.names.exists(parameters.contains)) match {
        case only :: Nil => only.read(parameters)
        case _           => Left("Should have exactly one of login_hint, id_token_hint and login_hint_token")
      }
    } {
      case hint: ByLoginHint      => byLoginHint.write(hint)
      case hint: ByIdToken        => byIdToken.write(hint)
      case hint: ByLoginHintToken => byLoginHintToken.write(hint)
    }
  }
}
