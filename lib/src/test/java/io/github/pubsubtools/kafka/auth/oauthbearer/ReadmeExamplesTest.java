package io.github.pubsubtools.kafka.auth.oauthbearer;

import static io.github.pubsubtools.kafka.auth.oauthbearer.Tokens.jwt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.node.ObjectNode;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The README's examples, read from it: each one in both engines. */
class ReadmeExamplesTest {
	private static final Pattern EXAMPLE = Pattern.compile("<!-- example: (\\S+) (jmespath|cel) -->\\s*```json\\n(.*?)```", Pattern.DOTALL);
	private static final Map<String, String> examples = new HashMap<>();

	@BeforeAll
	static void readReadme() throws Exception {
		Matcher m = EXAMPLE.matcher(Files.readString(Path.of(System.getProperty("readme", "../README.md"))));
		while (m.find()) {
			examples.put(m.group(1) + " " + m.group(2), m.group(3));
		}
	}

	static TokenPolicy example(String name, String engine) {
		return example(name, engine, claims -> { });
	}

	/** The example's token, with its claims edited. */
	static TokenPolicy example(String name, String engine, Consumer<ObjectNode> edit) {
		String json = examples.get(name + " " + engine);
		assertNotNull(json, "README example " + name + " " + engine);
		try {
			ObjectNode claims = (ObjectNode) PolicyInput.MAPPER.readTree(json);
			edit.accept(claims);
			TokenPolicy policy = TokenPolicy.parse(jwt(claims.toString()), Long.MAX_VALUE);
			assertFalse(policy.toString().contains("invalid"), name + " " + engine + ": " + policy);
			return policy;
		} catch (java.io.IOException e) {
			throw new AssertionError(name + " " + engine + " is not JSON", e);
		}
	}

	/** A request's facts, as the authorizer builds them. */
	static final class Request {
		final Map<String, Object> kafka = new HashMap<>();

		Request(String operation, String resourceType, String name) {
			kafka.put("operation", operation);
			kafka.put("resource_type", resourceType);
			kafka.put("resource_name", name);
			kafka.put("pattern_type", "LITERAL");
			kafka.put("topic_name", "TOPIC".equals(resourceType) ? name : null);
			kafka.put("by_resource_type", false);
			kafka.put("listener", "PUBLIC");
			kafka.put("security_protocol", "SASL_PLAINTEXT");
			kafka.put("client_id", "orders-producer-1");
			kafka.put("client_address", "10.0.0.12");
			kafka.put("principal", "User:orders-service");
			kafka.put("request", "PRODUCE");
			kafka.put("request_version", 9);
		}

		Request with(String key, Object value) {
			kafka.put(key, value);
			return this;
		}
	}

	static Request topic(String operation, String name) {
		return new Request(operation, "TOPIC", name);
	}

	static Request group(String operation, String name) {
		return new Request(operation, "GROUP", name);
	}

	static void allowed(TokenPolicy policy, Request request) {
		assertTrue(policy.decide(request.kafka).allowed(), () -> "should allow " + request.kafka + ": " + policy.decide(request.kafka));
	}

	static void denied(TokenPolicy policy, Request request) {
		assertFalse(policy.decide(request.kafka).allowed(), () -> "should deny " + request.kafka);
	}

	static void deniedBy(TokenPolicy policy, String ruleId, Request request) {
		TokenPolicy.Decision decision = policy.decide(request.kafka);
		assertFalse(decision.allowed(), () -> "should deny " + request.kafka);
		assertEquals(ruleId, decision.ruleId(), () -> request.kafka + ": " + decision);
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void producer(String engine) {
		TokenPolicy p = example("producer", engine);
		allowed(p, topic("WRITE", "orders"));
		allowed(p, topic("DESCRIBE", "payments"));
		denied(p, topic("WRITE", "audit"));
		denied(p, topic("READ", "orders"));
		denied(p, group("READ", "orders-consumer"));
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void consumer(String engine) {
		TokenPolicy p = example("consumer", engine);
		allowed(p, topic("READ", "orders"));
		allowed(p, topic("DESCRIBE", "payments"));
		allowed(p, group("READ", "orders-consumer"));
		allowed(p, group("DESCRIBE", "orders-consumer"));
		denied(p, group("READ", "other-group"));
		denied(p, topic("WRITE", "orders"));
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void prefixes(String engine) {
		TokenPolicy p = example("prefixes", engine);
		allowed(p, topic("WRITE", "orders.events"));
		allowed(p, topic("WRITE", null).with("by_resource_type", true));
		allowed(p, group("READ", "any-group"));
		deniedBy(p, "topic-prefix", topic("WRITE", "payments.events"));
		deniedBy(p, "client-id-prefix", topic("WRITE", "orders.events").with("client_id", "payments-app"));
		denied(p, topic("WRITE", "orders.events").with("client_id", "ordersx-app"));
		denied(p, topic("WRITE", "orders.events").with("client_id", null));
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void team(String engine) {
		TokenPolicy p = example("team", engine);
		allowed(p, topic("WRITE", "team-blue.events"));
		allowed(p, topic("READ", "team-blue.clicks-v2"));
		allowed(p, group("READ", "team-blue-app"));
		denied(p, topic("WRITE", "team-red.events"));
		denied(p, topic("WRITE", "team-blue.Events"));
		denied(p, topic("WRITE", "team-blue"));
		denied(p, group("READ", "team-red-app"));
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void scope(String engine) {
		TokenPolicy p = example("scope", engine);
		allowed(p, topic("WRITE", "orders.events"));
		allowed(p, topic("READ", "orders.events"));
		allowed(p, group("READ", "any-group"));
		denied(p, topic("WRITE", "payments.events"));

		TokenPolicy readOnly = example("scope", engine, claims -> claims.put("scope", "strmproc-kafka/broker strmproc-kafka/write-all"));
		allowed(readOnly, topic("READ", "orders.events"));
		deniedBy(readOnly, "write-needs-scope", topic("WRITE", "orders.events"));

		TokenPolicy noScope = example("scope", engine, claims -> claims.remove("scope"));
		deniedBy(noScope, "write-needs-scope", topic("WRITE", "orders.events"));
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void network(String engine) {
		TokenPolicy p = example("network", engine);
		allowed(p, topic("WRITE", "orders").with("listener", "PRIVATE").with("client_address", "10.1.2.3"));
		allowed(p, topic("READ", "orders").with("listener", "PUBLIC").with("client_address", "203.0.113.7"));
		deniedBy(p, "write-from-private", topic("WRITE", "orders").with("listener", "PUBLIC").with("client_address", "10.1.2.3"));
		deniedBy(p, "write-from-private", topic("WRITE", "orders").with("listener", "PRIVATE").with("client_address", "192.168.1.5"));
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void transactional(String engine) {
		TokenPolicy p = example("transactional", engine);
		allowed(p, new Request("WRITE", "TRANSACTIONAL_ID", "orders-tx-1"));
		allowed(p, new Request("DESCRIBE", "TRANSACTIONAL_ID", "orders-tx-1"));
		allowed(p, topic("WRITE", "orders.events"));
		allowed(p, group("READ", "orders-processor"));
		denied(p, new Request("WRITE", "TRANSACTIONAL_ID", "payments-tx-1"));
		denied(p, topic("READ", "orders.events"));
	}

	@ParameterizedTest
	@ValueSource(strings = { "jmespath", "cel" })
	void layered(String engine) {
		TokenPolicy p = example("layered", engine);
		allowed(p, topic("WRITE", "orders.events"));
		allowed(p, topic("READ", "orders.audit"));
		allowed(p, group("READ", "orders-app"));
		deniedBy(p, "audit-read-only", topic("WRITE", "orders.audit"));
		deniedBy(p, "no-internal", topic("READ", "__consumer_offsets"));
		denied(p, group("READ", "payments-app"));
		// The idempotent producer check passes the deny rules (and the authorizer then allows it: there are allow rules)
		assertEquals(null, p.decide(topic("WRITE", null).with("by_resource_type", true).kafka).ruleId());
	}
}
