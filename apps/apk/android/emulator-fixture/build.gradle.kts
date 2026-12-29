plugins { id("com.android.application") }

android {
    namespace = "io.github.atb00ker.palladium.fixture"
    compileSdk = 37
    buildToolsVersion = "36.0.0"
    defaultConfig {
        applicationId = "io.github.atb00ker.palladium.fixture"
        minSdk = 29
        targetSdk = 36
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        manifestPlaceholders["fixtureLabel"] = "Palladium Emulator Fixture"
    }
    buildTypes {
        create("peer") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".peer"
            manifestPlaceholders["fixtureLabel"] = "Palladium Peer Fixture"
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.4.1")
}
