import Dependencies._

ThisBuild / scalaVersion := "3.9.0"
ThisBuild / version      := "0.1.0-SNAPSHOT"

ThisBuild / scalacOptions := Seq(
  "-encoding",
  "UTF-8",
  "-no-indent",
  "-deprecation",
  "-feature",
  "-unchecked",
  "-Werror",
  "-Wunused:all",
  "-Wvalue-discard",
  "-Wnonunit-statement",
  "-language:strictEquality",
  "-Xcheck-macros",
  "-Xmax-inlines:64"
)

// The types that an API needs, and everything that the other module shares with them: tokens and their claims, DPoP,
// introspection, errors, the metadata of an API, and reading and writing JSON and forms.
lazy val core = (project in file("modules/core"))
  .settings(
    name := "oauth-oidc-types-core",
    typesSettings
  )

// What clients and authorization servers send each other: requests and responses, registration, the metadata of a
// server, and OpenID Connect.
lazy val protocol = (project in file("modules/protocol"))
  .dependsOn(core % "compile->compile;test->test")
  .settings(
    name := "oauth-oidc-types-protocol",
    typesSettings
  )

// Only runs the tasks of the two modules together. It has no code, so it is not published.
lazy val root = (project in file("."))
  .aggregate(core, protocol)
  .settings(
    name           := "oauth-oidc-types",
    publish / skip := true
  )
