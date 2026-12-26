package oauth

/** Reads and writes the requests and responses that are sent as a form, in a body or in a URL:
  * `FormDocument.read[TokenRequest](body)`. For those that are JSON, see [[JsonDocument]].
  *
  * Parameters that a class does not know are skipped, and one that is sent twice is refused, both as RFC 6749 section
  * 3.1 says.
  */
object FormDocument {

  /** The document, or what is wrong with it. The message names the parameter, but does not repeat its value. */
  def read[A: FormCodec](form: String): Either[String, A] = FormParameters.either(form).flatMap(read[A])

  def read[A: FormCodec as codec](parameters: FormParameters): Either[String, A] = codec.read(parameters)

  def write[A: FormCodec](document: A): String = parameters(document).render

  /** A request together with what proves who the client is. */
  def write[A: FormCodec](request: A, client: ClientAuthentication): String =
    parameters(request).and(parameters(client)).render

  /** The parameters without their encoding, for an HTTP library that does it, or for adding more of them. */
  def parameters[A: FormCodec as codec](document: A): FormParameters = codec.write(document)
}
