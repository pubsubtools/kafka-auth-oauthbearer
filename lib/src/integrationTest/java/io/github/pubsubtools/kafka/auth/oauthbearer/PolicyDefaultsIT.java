package io.github.pubsubtools.kafka.auth.oauthbearer;

import static io.github.pubsubtools.kafka.auth.oauthbearer.ClaimsAuthorizationIT.policy;
import static io.github.pubsubtools.kafka.auth.oauthbearer.ClaimsAuthorizationIT.producer;
import static io.github.pubsubtools.kafka.auth.oauthbearer.ClaimsAuthorizationIT.rule;
import static io.github.pubsubtools.kafka.auth.oauthbearer.ClaimsAuthorizationIT.send;
import static io.github.pubsubtools.kafka.auth.oauthbearer.ClaimsAuthorizationIT.sendFailure;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.List;
import java.util.Map;

import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.common.errors.TopicAuthorizationException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** A broker configured to allow tokens without a policy, and what no rule matches: the settings reach both plugin classes. */
class PolicyDefaultsIT {
	static ClaimsKafkaContainer kafka;

	@BeforeAll
	static void start() throws Exception {
		kafka = new ClaimsKafkaContainer()
			.withEnv("KAFKA_OAUTHBEARER_POLICY_MISSING", "allow")
			.withEnv("KAFKA_OAUTHBEARER_POLICY_NO_MATCH", "allow");
		kafka.start();
		try (Admin admin = Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.plaintextBootstrap()))) {
			admin.createTopics(List.of(new NewTopic("orders", 1, (short) 1), new NewTopic("payments", 1, (short) 1))).all().get(30, SECONDS);
		}
	}

	@AfterAll
	static void stop() {
		kafka.stop();
	}

	@Test
	void tokenWithoutAPolicyIsAllowed() throws Exception {
		try (KafkaProducer<String, String> producer = producer(kafka, "bob", Map.of())) {
			assertNotNull(send(producer, "orders"));
		}
	}

	@Test
	void unmatchedIsAllowedSoDenyRulesMakeABlocklist() throws Exception {
		try (KafkaProducer<String, String> producer = producer(kafka, "alice", policy(rule("no-orders", "cel", "deny", "kafka.topic_name == 'orders'")))) {
			assertNotNull(send(producer, "payments"));
			assertInstanceOf(TopicAuthorizationException.class, sendFailure(producer, "orders"));
		}
	}
}
