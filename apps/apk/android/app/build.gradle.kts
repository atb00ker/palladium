plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "io.github.atb00ker.palladium"
    compileSdk = 37
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "io.github.atb00ker.palladium"
        minSdk = 29
        targetSdk = 36
        val releaseVersion = providers.fileContents(rootProject.layout.projectDirectory.file("../../../package.json")).asText.map { json ->
            Regex("\"version\"\\s*:\\s*\"([^\"]+)\"").find(json)!!.groupValues[1]
        }.get()
        versionName = releaseVersion
        val (major, minor, patch) = releaseVersion.substringBefore('-').split('.').map(String::toInt)
        versionCode = (major * 10000 + minor * 100 + patch).coerceAtLeast(1)
    }
    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

val apkRoot = rootProject.layout.projectDirectory.dir("..")
val goEngine = apkRoot.dir("../../packages/firewall-android")
val firewallAar = layout.buildDirectory.file("generated/firewall/firewall.aar")
val buildEngine = tasks.register<Exec>("buildEngine") {
    inputs.file(apkRoot.file("build-engine.sh"))
    inputs.files(apkRoot.file("go.mod"), apkRoot.file("go.sum"))
    inputs.dir(apkRoot.dir("mobileengine"))
    inputs.dir(goEngine)
    outputs.file(firewallAar)
    commandLine(apkRoot.file("build-engine.sh").asFile, firewallAar.get().asFile)
}

dependencies {
    implementation(files(firewallAar).builtBy(buildEngine))
    implementation(project(":firewall-ui"))
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
}
