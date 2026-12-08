plugins {
	`java-library`
}

base {
	archivesName.set("kafka-auth-oauthbearer")
}

repositories {
	// A Kafka fork may be installed under an upstream release version (e.g. 3.7.2), so the local build wins for Kafka.
	mavenLocal {
		content {
			includeGroup("org.apache.kafka")
		}
	}
	mavenCentral()
}

// Kafka to compile and test against: -PkafkaVersion=4.4.0 or KAFKA_VERSION=4.4.0. The jar itself works with 3.x and 4.x.
val kafkaVersion: String = (findProperty("kafkaVersion") as String?) ?: System.getenv("KAFKA_VERSION") ?: "3.7.2"

// Kafka 4.x brokers need Java 17; 3.x brokers here also run on 17.
tasks.withType<JavaCompile>().configureEach {
	options.release.set(17)
	options.compilerArgs.addAll(listOf("-Xlint:unchecked", "-Xlint:deprecation"))
}

// The broker's libs/ provides these.
val brokerProvided = listOf(
	"org.apache.kafka:kafka-clients:$kafkaVersion",
	"org.apache.kafka:kafka-metadata:$kafkaVersion",
	"org.apache.kafka:kafka-server-common:$kafkaVersion",
	"com.fasterxml.jackson.core:jackson-databind:2.16.2",
	"org.slf4j:slf4j-api:1.7.36",
)

dependencies {
	brokerProvided.forEach {
		compileOnly(it)
		testImplementation(it)
	}
	// Rule engines, shipped to the broker's libs/ with the plugin (./gradlew copyDependencies).
	implementation("io.burt:jmespath-jackson:0.6.0") {
		exclude(group = "com.fasterxml.jackson.core")
	}
	// Self-contained: its protobuf, guava etc. are relocated, so they cannot clash with the broker's.
	implementation("org.projectnessie.cel:cel-standalone:0.8.0")
	testRuntimeOnly("org.slf4j:slf4j-simple:1.7.36")
}

tasks.register<Copy>("copyDependencies") {
	from(configurations.runtimeClasspath).into("dependencies")
}

testing {
	suites {
		val test by getting(JvmTestSuite::class) {
			useJUnitJupiter("5.11.4")

			targets.all {
				testTask.configure {
					// ReadmeExamplesTest checks the README's examples
					val readme = rootProject.file("README.md")
					inputs.file(readme).withPathSensitivity(PathSensitivity.NONE)
					systemProperty("readme", readme.absolutePath)
				}
			}
		}

		// Runs apache/kafka:<kafkaVersion> in Docker with this jar in libs/: ./gradlew integrationTest -PkafkaVersion=4.4.0
		val integrationTest by registering(JvmTestSuite::class) {
			useJUnitJupiter("5.11.4")

			dependencies {
				implementation("org.apache.kafka:kafka-clients:$kafkaVersion")
				implementation("org.testcontainers:testcontainers:2.0.3")
				// For the test login handler minting unsigned JWTs.
				implementation("com.fasterxml.jackson.core:jackson-databind:2.16.2")
				runtimeOnly("org.slf4j:slf4j-simple:1.7.36")
			}

			targets {
				all {
					testTask.configure {
						val pluginJar = tasks.jar.flatMap { it.archiveFile }
						val pluginRuntime = configurations.runtimeClasspath
						inputs.file(pluginJar)
						inputs.files(pluginRuntime)
						shouldRunAfter(tasks.named("test"))
						doFirst {
							val baseVersion = Regex("""^\d+\.\d+\.\d+""").find(kafkaVersion)?.value
								?: throw GradleException("kafkaVersion must start with x.y.z, got '$kafkaVersion'")
							val pluginLibs = listOf(pluginJar.get().asFile) + pluginRuntime.get().files
							systemProperty("it.pluginLibs", pluginLibs.joinToString(File.pathSeparator))
							systemProperty("it.kafkaImage", findProperty("kafkaImage") ?: "apache/kafka:$baseVersion")
						}
					}
				}
			}
		}
	}
}
