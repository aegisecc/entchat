import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm")
    id("org.jetbrains.kotlin.plugin.serialization")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
kotlin { compilerOptions { jvmTarget.set(JvmTarget.JVM_17) } }

val lazysodiumJava = "com.goterl:lazysodium-java:5.1.4"

dependencies {
    // Protocol code compiles against the LazySodium API; the app supplies lazysodium-android
    // (same classes and signatures) at runtime, tests supply lazysodium-java (desktop natives).
    compileOnly(lazysodiumJava)
    api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.11.0")
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    api("com.squareup.okhttp3:okhttp:4.12.0")

    testImplementation(lazysodiumJava)
    testImplementation(kotlin("test-junit"))
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
}

tasks.test {
    // The interop test drives the Node server/JS client in ../.. (skipped if node is missing).
    systemProperty("entchat.repoRoot", rootProject.projectDir.parentFile.absolutePath)
    testLogging { events("passed", "failed", "skipped"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
