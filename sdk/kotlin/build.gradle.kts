import org.gradle.api.attributes.Category
import org.gradle.api.attributes.Usage
import org.gradle.api.attributes.java.TargetJvmEnvironment
import org.gradle.api.component.SoftwareComponentFactory
import org.gradle.kotlin.dsl.support.serviceOf

plugins {
    kotlin("jvm") version "2.0.21" apply false
    kotlin("android") version "2.0.21" apply false
    id("com.android.library") version "8.7.2" apply false
    `maven-publish`
}

allprojects {
    group = property("msb.group").toString()
    version = property("msb.version").toString()
}

// Variant-aware umbrella publication (`dev.microsandbox:microsandbox`) via
// Gradle Module Metadata (`.module`):
// - Android builds automatically resolve `dev.microsandbox:microsandbox-android` (AAR + unkernel)
// - JVM desktop/server builds automatically resolve `dev.microsandbox:microsandbox-jvm` (libkrun / Cloud)
val softwareComponentFactory = serviceOf<SoftwareComponentFactory>()
val microsandboxUmbrella = softwareComponentFactory.adhoc("microsandboxUmbrella")

fun registerVariant(name: String, usageName: String, envName: String, targetProject: String) {
    val cfg = configurations.create(name) {
        isCanBeConsumed = true
        isCanBeResolved = false
        attributes {
            attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
            attribute(Usage.USAGE_ATTRIBUTE, objects.named(usageName))
            attribute(TargetJvmEnvironment.TARGET_JVM_ENVIRONMENT_ATTRIBUTE, objects.named(envName))
        }
    }
    dependencies.add(cfg.name, project(targetProject))
    microsandboxUmbrella.addVariantsFromConfiguration(cfg) {
        mapToMavenScope(if (usageName == Usage.JAVA_API) "compile" else "runtime")
    }
}

registerVariant("jvmApiElements", Usage.JAVA_API, TargetJvmEnvironment.STANDARD_JVM, ":core")
registerVariant("jvmRuntimeElements", Usage.JAVA_RUNTIME, TargetJvmEnvironment.STANDARD_JVM, ":core")
registerVariant("androidApiElements", Usage.JAVA_API, TargetJvmEnvironment.ANDROID, ":android")
registerVariant("androidRuntimeElements", Usage.JAVA_RUNTIME, TargetJvmEnvironment.ANDROID, ":android")

publishing {
    publications {
        create<MavenPublication>("microsandbox") {
            artifactId = "microsandbox"
            from(microsandboxUmbrella)
            pom {
                name.set("Microsandbox Kotlin SDK")
                description.set(
                    "Unified Kotlin SDK for Microsandbox: resolves to microsandbox-jvm on desktop/server and microsandbox-android on Android.",
                )
                url.set("https://microsandbox.dev")
            }
        }
    }
}
