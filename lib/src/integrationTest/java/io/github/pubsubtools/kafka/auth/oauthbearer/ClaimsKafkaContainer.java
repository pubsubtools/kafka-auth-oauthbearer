package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.io.File;
import java.time.Duration;

import com.github.dockerjava.api.command.InspectContainerResponse;

import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.MountableFile;

/**
 * Single-node KRaft broker from the stock apache/kafka image with this plugin in libs/.
 * PLAINTEXT is for the test's admin client (ANONYMOUS, a super user); SASL takes OAUTHBEARER with unsecured tokens,
 * which the broker validates with its default callback handler, so tests can mint tokens with any claims.
 */
public class ClaimsKafkaContainer extends GenericContainer<ClaimsKafkaContainer> {
	static final int PLAINTEXT_PORT = 9092;
	static final int SASL_PORT = 9093;
	static final long REAUTH_MS = 2000;

	public ClaimsKafkaContainer() {
		super(required("it.kafkaImage"));
		withExposedPorts(PLAINTEXT_PORT, SASL_PORT);
		for (String lib : required("it.pluginLibs").split(File.pathSeparator)) {
			withCopyFileToContainer(MountableFile.forHostPath(lib), "/opt/kafka/libs/" + new File(lib).getName());
		}
		// The advertised listeners need the mapped ports, known only once the container runs: wait for containerIsStarting.
		withCommand("bash", "-c", "while [ ! -s /tmp/advertised.listeners ]; do sleep 0.1; done;"
			+ " export KAFKA_ADVERTISED_LISTENERS=$(cat /tmp/advertised.listeners); exec /etc/kafka/docker/run");
		withEnv("CLUSTER_ID", "4L6g3nShT-eMCtK--X86sw");
		withEnv("KAFKA_NODE_ID", "1");
		withEnv("KAFKA_PROCESS_ROLES", "broker,controller");
		withEnv("KAFKA_LISTENERS", "PLAINTEXT://:9092,SASL://:9093,CONTROLLER://:9094,BROKER://:9095");
		withEnv("KAFKA_LISTENER_SECURITY_PROTOCOL_MAP", "PLAINTEXT:PLAINTEXT,SASL:SASL_PLAINTEXT,CONTROLLER:PLAINTEXT,BROKER:PLAINTEXT");
		withEnv("KAFKA_INTER_BROKER_LISTENER_NAME", "BROKER");
		withEnv("KAFKA_CONTROLLER_LISTENER_NAMES", "CONTROLLER");
		withEnv("KAFKA_CONTROLLER_QUORUM_VOTERS", "1@localhost:9094");
		withEnv("KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR", "1");
		withEnv("KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR", "1");
		withEnv("KAFKA_TRANSACTION_STATE_LOG_MIN_ISR", "1");
		withEnv("KAFKA_SASL_ENABLED_MECHANISMS", "OAUTHBEARER");
		withEnv("KAFKA_LISTENER_NAME_SASL_OAUTHBEARER_SASL_JAAS_CONFIG", "org.apache.kafka.common.security.oauthbearer.OAuthBearerLoginModule required;");
		withEnv("KAFKA_CONNECTIONS_MAX_REAUTH_MS", Long.toString(REAUTH_MS));
		withEnv("KAFKA_PRINCIPAL_BUILDER_CLASS", "io.github.pubsubtools.kafka.auth.oauthbearer.OAuthBearerClaimsPrincipalBuilder");
		withEnv("KAFKA_AUTHORIZER_CLASS_NAME", "io.github.pubsubtools.kafka.auth.oauthbearer.OAuthBearerClaimsAuthorizer");
		withEnv("KAFKA_SUPER_USERS", "User:ANONYMOUS");
		waitingFor(Wait.forLogMessage(".*Kafka Server started.*", 1).withStartupTimeout(Duration.ofMinutes(2)));
	}

	public String plaintextBootstrap() {
		return getHost() + ":" + getMappedPort(PLAINTEXT_PORT);
	}

	public String saslBootstrap() {
		return getHost() + ":" + getMappedPort(SASL_PORT);
	}

	@Override
	protected void containerIsStarting(InspectContainerResponse containerInfo) {
		copyFileToContainer(Transferable.of("PLAINTEXT://" + plaintextBootstrap() + ",SASL://" + saslBootstrap() + ",BROKER://localhost:9095"),
			"/tmp/advertised.listeners");
	}

	private static String required(String property) {
		String value = System.getProperty(property);
		if (null == value || value.isBlank()) {
			throw new IllegalStateException("System property " + property + " is not set; run via ./gradlew integrationTest");
		}
		return value;
	}
}
