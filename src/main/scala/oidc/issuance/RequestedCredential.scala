package oidc.issuance

/** What a [[CredentialRequest]] asks for (section 8.2). */
enum RequestedCredential derives CanEqual {

  /** Required if the token response had `credential_identifiers`. */
  case Identifier(id: CredentialIdentifier)

  /** Required otherwise. */
  case Configuration(id: CredentialConfigurationId)
}
