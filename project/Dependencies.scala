import sbt._

object Dependencies {
  private object Version {
    val iron     = "3.4.1"
    val jsoniter = "2.45.0"
    val munit    = "1.3.7"
  }

  // Types that check their value. Part of the public API: a refined type is an iron type.
  lazy val iron = "io.github.iltotore" %% "iron" % Version.iron

  // The JSON of the documents. iron-jsoniter checks refined types when they are read. The macros write the codecs while
  // compiling, so they are not needed at run time.
  lazy val ironJsoniter   = "io.github.iltotore"                    %% "iron-jsoniter"         % Version.iron
  lazy val jsoniterCore   = "com.github.plokhotnyuk.jsoniter-scala" %% "jsoniter-scala-core"   % Version.jsoniter
  lazy val jsoniterMacros = "com.github.plokhotnyuk.jsoniter-scala" %% "jsoniter-scala-macros" % Version.jsoniter

  lazy val munit = "org.scalameta" %% "munit" % Version.munit

  /** The libraries that every module with types uses. */
  lazy val sharedDependencySettings: Seq[Setting[?]] = Seq(
    Keys.libraryDependencies ++= Seq(
      iron,
      ironJsoniter,
      jsoniterCore,
      jsoniterMacros % "compile-internal,test-internal",
      munit          % Test
    )
  )
}
