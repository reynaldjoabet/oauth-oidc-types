package oidc.nativesso

import io.github.iltotore.iron.*
import oauth.*

/** A `device_secret` (section 3.2). It stands for the device and for who is signed in there, and is shared by the apps
  * of one vendor, in the keychain for example. With the ID token, it signs the user in to another of these apps.
  *
  * Only the server knows what is in it. The draft sets no limits, so the characters and the length are our own rule.
  */
final class DeviceSecret private (value: String :| TokenText) extends Credential[TokenText](value)
object DeviceSecret extends CredentialCompanion[DeviceSecret, TokenText](new DeviceSecret(_))
