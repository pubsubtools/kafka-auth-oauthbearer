package io.github.pubsubtools.kafka.auth.oauthbearer;

import static java.util.concurrent.TimeUnit.SECONDS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;

import org.apache.kafka.clients.CommonClientConfigs;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.producer.RecordMetadata;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.config.SaslConfigs;
import org.apache.kafka.common.errors.AuthorizationException;
import org.apache.kafka.common.errors.TopicAuthorizationException;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.extension.TestWatcher;

class ClaimsAuthorizationIT {
	static ClaimsKafkaContainer kafka;

	@RegisterExtension
	static TestWatcher brokerLogsOnFailure = new TestWatcher() {
		@Override
		public void testFailed(ExtensionContext context, Throwable cause) {
			System.err.println("Broker logs for " + context.getDisplayName() + ":\n" + kafka.getLogs());
		}
	};

	@BeforeAll
	static void start() throws Exception {
		kafka = new ClaimsKafkaContainer();
		kafka.start();
		try (Admin admin = Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.plaintextBootstrap()))) {
			admin.createTopics(List.of("orders", "team-a", "payments").stream().map(t -> new NewTopic(t, 1, (short) 1)).toList())
				.all().get(30, SECONDS);
		}
	}

	@AfterAll
	static void stop() {
		kafka.stop();
	}

	/** A producer whose unsigned token has sub=user plus the given claims. */
	static KafkaProducer<String, String> producer(String user, Map<String, Object> claims) {
		return producer(kafka, user, claims);
	}

	static KafkaProducer<String, String> producer(ClaimsKafkaContainer kafka, String user, Map<String, Object> claims) {
		Map<String, Object> tokenClaims = new HashMap<>(claims);
		tokenClaims.put("sub", user);
		Map<String, Object> config = new HashMap<>();
		config.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.saslBootstrap());
		config.put(CommonClientConfigs.SECURITY_PROTOCOL_CONFIG, "SASL_PLAINTEXT");
		config.put(SaslConfigs.SASL_MECHANISM, "OAUTHBEARER");
		config.put(SaslConfigs.SASL_LOGIN_CALLBACK_HANDLER_CLASS, UnsignedJwtLoginCallbackHandler.class);
		config.put(SaslConfigs.SASL_JAAS_CONFIG, "org.apache.kafka.common.security.oauthbearer.OAuthBearerLoginModule required"
			+ " claims=\"" + UnsignedJwtLoginCallbackHandler.claimsOption(tokenClaims) + "\";");
		config.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class);
		config.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class);
		config.put(ProducerConfig.MAX_BLOCK_MS_CONFIG, 15_000);
		config.put(ProducerConfig.DELIVERY_TIMEOUT_MS_CONFIG, 15_000);
		config.put(ProducerConfig.REQUEST_TIMEOUT_MS_CONFIG, 10_000);
		return new KafkaProducer<>(config);
	}

	static RecordMetadata send(KafkaProducer<String, String> producer, String topic) throws Exception {
		return producer.send(new ProducerRecord<>(topic, "k", "v")).get(30, SECONDS);
	}

	static Throwable sendFailure(KafkaProducer<String, String> producer, String topic) throws Exception {
		try {
			send(producer, topic);
		} catch (ExecutionException e) {
			return e.getCause();
		} catch (KafkaException e) {
			return e;
		}
		throw new AssertionError("send to " + topic + " was allowed");
	}

	static Map<String, Object> rule(String id, String engine, String effect, String expression) {
		return Map.of("id", id, "engine", engine, "effect", effect, "rule", expression);
	}

	@SafeVarargs
	static Map<String, Object> policy(Map<String, Object>... rules) {
		return Map.of("kafka-policy", List.of(rules));
	}

	static Map<String, Object> with(Map<String, Object> claims, String name, Object value) {
		Map<String, Object> result = new HashMap<>(claims);
		result.put(name, value);
		return result;
	}

	// The rule from the design: topics listed in another claim.
	static final Map<String, Object> RULE1 = rule("rule1", "jmespath", "allow", "contains(token.\"kafka-allowed-topics\", kafka.topic_name)");

	@Test
	void jmesPathPolicyAllowsTopicsFromAnotherClaim() throws Exception {
		try (KafkaProducer<String, String> producer = producer("alice", with(policy(RULE1), "kafka-allowed-topics", List.of("orders", "team-a")))) {
			assertEquals("orders", send(producer, "orders").topic());
			assertEquals("team-a", send(producer, "team-a").topic());
			TopicAuthorizationException denied = assertInstanceOf(TopicAuthorizationException.class, sendFailure(producer, "payments"));
			assertEquals(Set.of("payments"), denied.unauthorizedTopics());
			assertNotNull(send(producer, "orders"), "an allowed topic still works on the same producer");
		}
	}

	@Test
	void celPolicyWithRegex() throws Exception {
		try (KafkaProducer<String, String> producer = producer("carol", policy(rule("teams", "cel", "allow",
				"kafka.resource_type == 'TOPIC' && kafka.topic_name.matches('^team-')")))) {
			assertNotNull(send(producer, "team-a"));
			assertInstanceOf(TopicAuthorizationException.class, sendFailure(producer, "orders"));
		}
	}

	@Test
	void policyAsAJsonStringClaim() throws Exception {
		try (KafkaProducer<String, String> producer = producer("frank",
				Map.of("kafka-policy", "[{\"rule\":\"kafka.topic_name == 'payments'\"}]"))) {
			assertNotNull(send(producer, "payments"));
			assertInstanceOf(TopicAuthorizationException.class, sendFailure(producer, "orders"));
		}
	}

	@Test
	void denyRulesWinOverAllowRules() throws Exception {
		try (KafkaProducer<String, String> producer = producer("dave", policy(
				rule("everything", "jmespath", "allow", "`true`"),
				rule("no-orders", "cel", "deny", "kafka.topic_name == 'orders'")))) {
			assertNotNull(send(producer, "payments"));
			assertInstanceOf(TopicAuthorizationException.class, sendFailure(producer, "orders"));
		}
	}

	@Test
	void invalidPolicyDeniesEverything() throws Exception {
		try (KafkaProducer<String, String> producer = producer("erin", policy(
				rule("everything", "jmespath", "allow", "`true`"),
				rule("typo", "jmsespath", "allow", "`true`")))) {
			assertInstanceOf(AuthorizationException.class, sendFailure(producer, "orders"));
		}
	}

	@Test
	void tokenWithoutAPolicyFallsBackToAcls() throws Exception {
		// No ACLs and allow.everyone.if.no.acl.found=false: denied (cluster-level for the idempotent producer id).
		try (KafkaProducer<String, String> producer = producer("bob", Map.of("kafka-allowed-topics", List.of("orders")))) {
			assertInstanceOf(AuthorizationException.class, sendFailure(producer, "orders"));
		}
	}

	@Test
	void keepsWorkingAcrossReauthentication() throws Exception {
		try (KafkaProducer<String, String> producer = producer("alice", with(policy(RULE1), "kafka-allowed-topics", List.of("orders")))) {
			send(producer, "orders");
			Thread.sleep(3 * ClaimsKafkaContainer.REAUTH_MS);
			send(producer, "orders");
			assertInstanceOf(TopicAuthorizationException.class, sendFailure(producer, "payments"));

			double reauthentications = producer.metrics().entrySet().stream()
				.filter(e -> "successful-reauthentication-total".equals(e.getKey().name()))
				.mapToDouble(e -> ((Number) e.getValue().metricValue()).doubleValue())
				.sum();
			assertTrue(reauthentications > 0, "the broker made the producer re-authenticate");
		}
	}
}
