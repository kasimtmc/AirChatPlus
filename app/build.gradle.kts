import javax.inject.Inject
import org.gradle.process.ExecOperations

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.plyg.airchatplus"
    compileSdk {
        version = release(37)
    }
    // Needed to strip the native libraries (Rust core, JNA) when packaging.
    ndkVersion = libs.versions.ndk.get()

    defaultConfig {
        applicationId = "com.plyg.airchatplus"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"

        ndk {
            abiFilters += providers.gradleProperty("airchatplus.abis").get().split(",")
        }
        buildConfigField("String", "SERVER_NAME", "\"${providers.gradleProperty("airchatplus.serverName").get()}\"")
        buildConfigField("String", "SERVER_URL", "\"${providers.gradleProperty("airchatplus.serverUrl").get()}\"")
    }

    buildTypes {
        release {
            optimization {
                enable = true
                // Not JNA nor the generated bindings, which JNA reaches by reflection.
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
                keepRules { files.add(file("proguard-rules.pro")) }
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        buildConfig = true
        compose = true
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    // UniFFI's Kotlin bindings call into the Rust library through JNA.
    implementation(libs.jna) {
        artifact { type = "aar" }
    }
}

/** Runs cargo inside the Rust workspace. */
abstract class CargoTask : DefaultTask() {
    @get:Inject
    abstract val exec: ExecOperations

    @get:Internal
    abstract val workspace: DirectoryProperty

    protected fun cargo(args: List<String>, env: Map<String, String> = emptyMap()) {
        // Android Studio does not always inherit the shell PATH, so prefer rustup's default location.
        val cargoHome = System.getenv("CARGO_HOME")?.let(::File)
            ?: File(System.getProperty("user.home"), ".cargo")
        val cargo = File(cargoHome, "bin/cargo").takeIf { it.canExecute() }?.path ?: "cargo"
        try {
            exec.exec {
                workingDir = workspace.get().asFile
                environment(env)
                commandLine(listOf(cargo) + args)
            }
        } catch (e: Exception) {
            throw GradleException("cargo ${args.first()} failed. Are Rust and cargo-ndk installed?", e)
        }
    }
}

/** Cross-compiles the Rust core for each Android ABI with cargo-ndk. */
abstract class CargoNdkBuild : CargoTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:Input
    abstract val abis: ListProperty<String>

    @get:Input
    abstract val apiLevel: Property<Int>

    @get:Internal
    abstract val ndkDirectory: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun build() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        cargo(
            listOf("ndk", "--platform", apiLevel.get().toString()) +
                abis.get().flatMap { listOf("-t", it) } +
                listOf("-o", out.path, "build", "--release", "-p", "airchatplus-ffi"),
            env = mapOf("ANDROID_NDK_HOME" to ndkDirectory.get().asFile.path),
        )
    }
}

/** Generates the Kotlin bindings from the metadata embedded in a built airchatplus-ffi library. */
abstract class UniffiBindgen : CargoTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val library: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val config: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        cargo(
            listOf(
                "run", "-p", "uniffi-bindgen", "--",
                "generate", "--library", library.get().asFile.path,
                "--language", "kotlin", "--out-dir", out.path, "--no-format",
            )
        )
    }
}

val rustWorkspace: Directory = rootProject.layout.projectDirectory.dir("rust")
// The protocol crate is a sibling checkout until it is pinned to a tag (rust/Cargo.toml).
val rustSources = files(
    fileTree(rustWorkspace) { exclude("target/**") },
    fileTree(rootProject.layout.projectDirectory.dir("../airchat-protocol")) { include("src/**", "Cargo.toml") },
)
val androidAbis = providers.gradleProperty("airchatplus.abis").get().split(",")

androidComponents {
    onVariants { variant ->
        val suffix = variant.name.replaceFirstChar { it.uppercase() }
        val cargoBuild = tasks.register<CargoNdkBuild>("cargoNdkBuild$suffix") {
            workspace.set(rustWorkspace)
            sources.from(rustSources)
            abis.set(androidAbis)
            apiLevel.set(variant.minSdk.apiLevel)
            ndkDirectory.set(androidComponents.sdkComponents.ndkDirectory)
        }
        val bindgen = tasks.register<UniffiBindgen>("uniffiBindgen$suffix") {
            workspace.set(rustWorkspace)
            // Any ABI works: the metadata is identical, only the machine code differs.
            library.set(cargoBuild.flatMap { it.outputDir.file("${androidAbis.first()}/libairchatplus_ffi.so") })
            config.set(rustWorkspace.file("airchatplus-ffi/uniffi.toml"))
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoBuild, CargoNdkBuild::outputDir)
        variant.sources.kotlin?.addGeneratedSourceDirectory(bindgen, UniffiBindgen::outputDir)
    }
}
