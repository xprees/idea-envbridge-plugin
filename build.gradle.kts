import org.jetbrains.changelog.Changelog
import org.jetbrains.changelog.markdownToHTML
import org.jetbrains.intellij.platform.gradle.IntelliJPlatformType
import org.jetbrains.intellij.platform.gradle.TestFrameworkType

plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jetbrains.intellij.platform")
    id("org.jetbrains.changelog")
}

// ---- Plugin version ---------------------------------------------------------------------------------------------
// 1. -PpluginVersion / PLUGIN_VERSION: used as given.
// 2. A version tag on HEAD (0.2.1, v0.2.1, 0.3.0-beta.1): that version. This is what the release workflow builds, so the
//    tag name, the plugin version and the Marketplace channel (taken from the suffix) always agree.
// 3. Otherwise <major>.<minor>.<next patch>: major/minor from PLUGIN_VERSION_MAJOR/MINOR, else pluginVersionMajor/Minor
//    (gradle.properties or -P), else 0.1, next patch = highest released <major>.<minor>.N tag + 1, or 0 without tags.
class VersionTag(val major: Int, val minor: Int, val patch: Int, val suffix: String) {
    val version get() = "$major.$minor.$patch$suffix"
}

fun parseVersionTag(tag: String): VersionTag? =
    Regex("""v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.]+)?""").matchEntire(tag)?.destructured
        ?.let { (major, minor, patch, suffix) -> VersionTag(major.toInt(), minor.toInt(), patch.toInt(), suffix) }

/** Output lines of a git command, or null when git or the repository isn't available. */
fun git(vararg args: String): List<String>? = runCatching {
    val output = providers.exec {
        commandLine("git", *args)
        isIgnoreExitValue = true
    }
    if (output.result.get().exitValue == 0) output.standardOutput.asText.get().lines().map(String::trim).filter(String::isNotEmpty) else null
}.getOrNull()

/** GitHub Actions passes an undefined `vars.X` as an empty string, so blank counts as not set. */
fun versionVariable(property: String, env: String, fallback: String) =
    providers.environmentVariable(env).map(String::trim).filter(String::isNotEmpty)
        .orElse(providers.gradleProperty(property).map(String::trim).filter(String::isNotEmpty))
        .orElse(fallback).get()

val explicitVersion = providers.gradleProperty("pluginVersion").orElse(providers.environmentVariable("PLUGIN_VERSION"))
    .map(String::trim).filter(String::isNotEmpty).orNull
val tagOnHead = git("tag", "--points-at", "HEAD").orEmpty().mapNotNull(::parseVersionTag)
    .maxWithOrNull(compareBy<VersionTag>({ it.major }, { it.minor }, { it.patch }))

/** Where [pluginVersion] came from: "explicit", "tag" or "derived" (only the first two may be published). */
val pluginVersionSource = when {
    explicitVersion != null -> "explicit"
    tagOnHead != null -> "tag"
    else -> "derived"
}

val pluginVersion: String = when (pluginVersionSource) {
    "explicit" -> explicitVersion!!.removePrefix("v")
    "tag" -> tagOnHead!!.version
    else -> {
        val major = versionVariable("pluginVersionMajor", "PLUGIN_VERSION_MAJOR", "0").toInt()
        val minor = versionVariable("pluginVersionMinor", "PLUGIN_VERSION_MINOR", "1").toInt()
        val releasedPatches = git("tag", "--list").orEmpty().mapNotNull(::parseVersionTag)
            .filter { it.major == major && it.minor == minor && it.suffix.isEmpty() }
            .map { it.patch }
        "$major.$minor.${(releasedPatches.maxOrNull() ?: -1) + 1}"
    }
}

version = pluginVersion

val platformVersion = providers.gradleProperty("platformVersion")

// "2026.2.3" -> "262": two-digit year followed by the release number, which is how IDE build numbers start.
// (Written out inline: a shared helper function would make these providers reference the build script, which the configuration cache refuses.)
val pluginSinceBuild = providers.gradleProperty("pluginSinceBuild").orElse(
    platformVersion.map { version ->
        val (year, release) = version.split('.').map(String::toInt)
        "${year - 2000}$release"
    },
)
// No upper bound by default: the plugin is declared compatible with every future IDE and narrowed (-PpluginUntilBuild=263.*)
// only if a newer release turns out to break it.
val pluginUntilBuild = providers.gradleProperty("pluginUntilBuild")

/** Comma separated version list from gradle.properties. */
fun versionList(property: String) = providers.gradleProperty(property).map { list -> list.split(',').map(String::trim).filter(String::isNotEmpty) }


dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.assertj:assertj-core:3.27.7")

    intellijPlatform {
        intellijIdea(platformVersion)
        // Each of these is an optional dependency in plugin.xml (config-file), so the plugin also loads in IDEs without them
        bundledPlugins(
            "com.intellij.java", "com.intellij.gradle", "org.jetbrains.idea.maven",
            "NodeJS", "JavaScript", "Docker", "org.jetbrains.plugins.terminal",
            "com.intellij.database", "com.intellij.modules.json", "org.toml.lang",
        )
        // Not bundled with IntelliJ IDEA: the versions compatible with platformVersion are looked up on the Marketplace
        compatiblePlugins("PythonCore", "org.jetbrains.plugins.go")
        testFramework(TestFrameworkType.Platform)
        // pinned: see gradle.properties
        pluginVerifier(providers.gradleProperty("pluginVerifierVersion"))
        zipSigner(providers.gradleProperty("zipSignerVersion"))
    }
}

// Version ranges (the IntelliJ test framework is requested as [261, 261.x]) are looked up again after Gradle's default 24 hours,
// which makes CI ask Maven Central for maven-metadata.xml even with a restored cache; the range is capped, so a week is safe.
configurations.configureEach {
    resolutionStrategy.cacheDynamicVersionsFor(7, "days")
}

kotlin {
    // Java 21 bytecode runs on every supported IDE (2026.1 ships a Java 21 runtime, 2026.2+ run Java 25).
    jvmToolchain(21)
    compilerOptions {
        // Classes inherit the JVM default methods of platform interfaces instead of getting generated overrides for every one of them
        jvmDefault.set(org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode.NO_COMPATIBILITY)
    }
}

intellijPlatform {
    // Kotlin only, no .form files: bytecode instrumentation (@NotNull checks, UI Designer) buys nothing.
    instrumentCode = false

    pluginConfiguration {
        name = "EnvBridge"
        version = pluginVersion
        description = providers.fileContents(layout.projectDirectory.file("README.md")).asText.map {
            val start = "<!-- Plugin description -->"
            val end = "<!-- Plugin description end -->"
            with(it.lines()) {
                if (!containsAll(listOf(start, end))) {
                    throw GradleException("Plugin description section not found in README.md:\n$start ... $end")
                }
                subList(indexOf(start) + 1, indexOf(end)).joinToString("\n").let(::markdownToHTML)
            }
        }

        val changelog = project.changelog
        changeNotes = version.map { pluginVersion ->
            with(changelog) {
                renderItem(
                    (getOrNull(pluginVersion) ?: getUnreleased())
                        .withHeader(false)
                        .withEmptySections(false),
                    Changelog.OutputType.HTML,
                )
            }
        }

        ideaVersion {
            sinceBuild = pluginSinceBuild
            untilBuild = pluginUntilBuild
        }
    }

    signing {
        certificateChain = providers.environmentVariable("CERTIFICATE_CHAIN")
        privateKey = providers.environmentVariable("PRIVATE_KEY")
        password = providers.environmentVariable("PRIVATE_KEY_PASSWORD")
    }

    publishing {
        token = providers.environmentVariable("PUBLISH_TOKEN")
        // 0.1.0 -> default channel, 0.1.0-beta.1 -> "beta"
        channels = listOf(pluginVersion.substringAfter('-', "").substringBefore('.').ifEmpty { "default" })
    }

    pluginVerification {
        ides {
            // every supported IDE generation, so a break on any of them shows up in CI
            versionList("verifyIdeaVersions").get().forEach { create(IntelliJPlatformType.IntellijIdea, it) }
            versionList("verifyWebStormVersions").get().forEach { create(IntelliJPlatformType.WebStorm, it) }
            versionList("verifyPyCharmVersions").get().forEach { create(IntelliJPlatformType.PyCharm, it) }
            versionList("verifyGoLandVersions").get().forEach { create(IntelliJPlatformType.GoLand, it) }
            versionList("verifyDataGripVersions").get().forEach { create(IntelliJPlatformType.DataGrip, it) }
            versionList("verifyRiderVersions").get().forEach {
                // Rider has no installer-based resolution (intellij-platform-gradle-plugin#1852)
                create(IntelliJPlatformType.Rider, it) { useInstaller = false }
            }
        }
    }
}

// `runIdeLatest`: the plugin in the newest IDEA the Plugin Verifier checks (the last of verifyIdeaVersions), next to `runIde`'s
// oldest supported one. Platform changes such as modules moving into separate plugins only show up when the plugin really runs there.
intellijPlatformTesting {
    runIde {
        register("runIdeLatest") {
            type = IntelliJPlatformType.IntellijIdea
            version = versionList("verifyIdeaVersions").map { it.last() }
        }
    }
}

changelog {
    groups.empty()
    // tags are plain versions (0.1.0), so compare/commit links in the changelog must not add the default "v" prefix
    versionPrefix = ""
    repositoryUrl = providers.gradleProperty("pluginRepositoryUrl")
}

// Publishing is only allowed for tagged (or explicitly versioned) builds, so a Marketplace upload can never carry a guessed version.
val checkPublishable = tasks.register("checkPublishable") {
    val source = pluginVersionSource
    val version = pluginVersion
    doLast {
        check(source != "derived") {
            "Refusing to publish $version: HEAD has no version tag. Publish a GitHub release (its tag becomes the version) " +
                "or pass -PpluginVersion. If the tag exists, make sure it was fetched (checkout with fetch-depth: 0)."
        }
    }
}


/** `integrationTest` asked for (or -PintegrationTests): the test task then runs only the integration tests. */
val integrationTestsRequested: Boolean = providers.gradleProperty("integrationTests").isPresent ||
    gradle.startParameter.taskNames.any { it.substringAfterLast(':') == "integrationTest" }

tasks {
    named("signPlugin") { dependsOn(checkPublishable) }
    named("publishPlugin") { dependsOn(checkPublishable) }

    wrapper {
        gradleVersion = "9.9.0"
    }

    // License and notices ship inside the plugin
    processResources {
        from(files("LICENSE", "NOTICE")) {
            into("META-INF")
        }
    }

    test {
        testLogging {
            events("failed", "skipped")
            exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        }
        // Integration tests talk to real servers (scripts/integration/start.sh): only with -PintegrationTests, then only them
        if (integrationTestsRequested) {
            filter.includeTestsMatching("*IntegrationTest")
            systemProperty("envbridge.it.env", layout.buildDirectory.file("integration.env").get().asFile.absolutePath)
            outputs.upToDateWhen { false }
            testLogging.events("passed", "failed", "skipped")
        } else {
            exclude("**/*IntegrationTest.class")
        }
    }
}

// `resolveTestDependencies`: downloads what the test and integration-test jobs need (the IntelliJ test framework, JUnit…) without
// running anything. CI's Build job runs it so the Gradle cache it saves holds them: the Test, Integration tests and Verify jobs only
// read that cache, and without it every one of them asked Maven Central again (and got 429 Too Many Requests at times).
tasks.register("resolveTestDependencies") {
    group = "build setup"
    description = "Resolves the test classpaths so they end up in the Gradle cache"
    inputs.files(configurations.named("testCompileClasspath"), configurations.named("testRuntimeClasspath"))
    doLast { }
}

// `integrationTest`: the tests against real Vault, OpenBao, Infisical, LocalStack and Vaultwarden servers. Start them first:
//   scripts/integration/start.sh && ./gradlew integrationTest
tasks.register("integrationTest") {
    group = "verification"
    description = "Runs the integration tests against the servers of scripts/integration/start.sh"
    dependsOn(tasks.test)
}
