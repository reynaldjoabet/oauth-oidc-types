package oidc.assurance

import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import oauth.*

// OpenID Connect for Identity Assurance 1.0, its Schema Definition 1.0 and Claims Registration 1.0, and OpenID
// Attachments 1.0.
//
// A provider that checked who a person is can say so for single claims: which ones, by which rules, and with what
// evidence. The section numbers here are those of the Schema Definition, unless the comment says otherwise.
//
// The specifications define hardly any values for frameworks, documents and methods. The parties of a federation agree
// on them.

/** A `trust_framework`: the rules by which the claims were checked, such as `de_aml` or `eidas` (section 5.4.2). */
type TrustFramework = TrustFramework.T
object TrustFramework extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An identifier that the parties agreed on: an assurance level, the type of a document, a method, or an algorithm. */
type AssuranceIdentifier = AssuranceIdentifier.T
object AssuranceIdentifier extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `type` of an [[Evidence]] (section 5.4.4). */
type EvidenceType = EvidenceType.T
object EvidenceType extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived

  /** A passport, an identity card or another document. */
  val Document: EvidenceType = EvidenceType("document")

  /** An entry in a register or another database. */
  val ElectronicRecord: EvidenceType = EvidenceType("electronic_record")

  /** Someone confirmed it. */
  val Vouch: EvidenceType = EvidenceType("vouch")

  /** The person signed with a certificate that says who they are. */
  val ElectronicSignature: EvidenceType = EvidenceType("electronic_signature")
}

/** A date: `YYYY-MM-DD` (section 5.4.4). Whether the month has that day is not checked. */
type EvidenceDate = EvidenceDate.T
object EvidenceDate extends RefinedSubtype[String, EvidenceDateText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A time: `YYYY-MM-DDThh:mm[:ss]TZD`, such as `2012-04-23T18:25Z` (section 5.4.2). Kept as text, because the seconds
  * may be missing.
  */
type EvidenceTime = EvidenceTime.T
object EvidenceTime extends RefinedSubtype[String, EvidenceTimeText] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A country: three letters, such as `DEU`, or two for older systems. Codes of travel documents (ICAO 9303) can be
  * shorter, such as `D` for Germany. Whether the country exists is not checked.
  */
type CountryCode = CountryCode.T
object CountryCode
    extends RefinedSubtype[String, DescribedAs[CompiledMatch["[A-Z]{1,3}"], "Should be one to three capital letters"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One of the `attachments_supported` (OpenID Attachments section 8). */
type AttachmentType = AttachmentType.T
object AttachmentType extends RefinedSubtype[String, UnquotedAscii] {
  given CanEqual[T, T] = CanEqual.derived

  /** The file is in the JSON. */
  val Embedded: AttachmentType = AttachmentType("embedded")

  /** The file is at a URL. */
  val External: AttachmentType = AttachmentType("external")
}

/** The bytes of a file or a hash in base64 (RFC 4648 section 4), with its padding. */
type Base64 = Base64.T
object Base64 extends RefinedSubtype[String, Base64Text] {
  given CanEqual[T, T] = CanEqual.derived
}

// --- Rules ---

/** `YYYY-MM-DD`. */
type EvidenceDateText =
  DescribedAs[CompiledMatch["\\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\\d|3[01])"], "Should be a date: YYYY-MM-DD"]

/** `YYYY-MM-DDThh:mm[:ss]TZD`. A fraction of a second is accepted as well: that is our own rule. */
type EvidenceTimeText =
  DescribedAs[
    CompiledMatch[
      "\\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\\d|3[01])T(?:[01]\\d|2[0-3]):[0-5]\\d(?::(?:[0-5]\\d|60)(?:\\.\\d+)?)?(?:Z|[+-](?:[01]\\d|2[0-3]):?[0-5]\\d)"
    ],
    "Should be a time with its time zone: YYYY-MM-DDThh:mm:ssZ, where the seconds may be missing"
  ]

/** Groups of four characters, the last one filled with `=`. `*+` keeps the regex from using the stack for each group,
  * so a large file is safe.
  */
type Base64Text =
  DescribedAs[
    CompiledMatch["(?=.)(?:[A-Za-z0-9+/]{4})*+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"],
    "Should be base64 with padding, and not empty"
  ]
