plugins {
    kotlin("jvm")
    `maven-publish`
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    implementation("net.java.dev.jna:jna:5.15.0")

    testImplementation(kotlin("test-junit5"))
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:5.11.3")
}

tasks.test {
    useJUnitPlatform()
    val configuredJnaPath = System.getProperty("jna.library.path")
    val defaultNativeDir = rootProject.projectDir.resolve("../../target/release-small").canonicalFile
    if (configuredJnaPath != null) {
        systemProperty("jna.library.path", configuredJnaPath)
    } else if (defaultNativeDir.isDirectory) {
        systemProperty("jna.library.path", defaultNativeDir.absolutePath)
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "microsandbox-core"
            from(components["java"])
            pom {
                name.set("Microsandbox Core (Kotlin)")
                description.set("Pure-Kotlin core API, builders, and engine contract for Microsandbox.")
                url.set("https://microsandbox.dev")
            }
        }
    }
}
