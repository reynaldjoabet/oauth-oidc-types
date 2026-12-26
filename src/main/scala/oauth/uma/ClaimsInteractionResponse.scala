package oauth.uma

import oauth.*

/** Sends the user back to the client (UMA 2.0 Grant section 3.3.3), in the query of its claims redirect URI. */
enum ClaimsInteractionResponse derives CanEqual {

  /** The server has asked the user. Whether that is enough shows the next token request, with this new ticket. */
  case Completed(ticket: PermissionTicket, state: Option[State] = None)

  /** Something is wrong with the request. The error is that of an authorization request (RFC 6749 section 4.1.2.1). */
  case Refused(
      error: ErrorCode,
      errorDescription: Option[ErrorDescription] = None,
      errorUri: Option[ErrorUri] = None,
      state: Option[State] = None
  )
}

object ClaimsInteractionResponse {
  private val completed: FormCodec[Completed] = FormCodec.derived
  private val refused: FormCodec[Refused]     = FormCodec.derived

  given FormCodec[ClaimsInteractionResponse] =
    FormCodec[ClaimsInteractionResponse](completed.names ++ refused.names) { parameters =>
      if (parameters.contains(ParameterName.Error)) refused.read(parameters) else completed.read(parameters)
    } {
      case sent: Completed => completed.write(sent)
      case sent: Refused   => refused.write(sent)
    }
}
