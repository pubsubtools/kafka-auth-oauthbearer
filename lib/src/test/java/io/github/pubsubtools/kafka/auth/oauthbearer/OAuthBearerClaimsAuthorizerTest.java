package io.github.pubsubtools.kafka.auth.oauthbearer;

import static io.github.pubsubtools.kafka.auth.oauthbearer.Tokens.jwt;
import static org.apache.kafka.common.acl.AclOperation.DESCRIBE;
import static org.apache.kafka.common.acl.AclOperation.IDEMPOTENT_WRITE;
import static org.apache.kafka.common.acl.AclOperation.READ;
import static org.apache.kafka.common.acl.AclOperation.WRITE;
import static org.apache.kafka.server.authorizer.AuthorizationResult.ALLOWED;
import static org.apache.kafka.server.authorizer.AuthorizationResult.DENIED;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.kafka.common.acl.AclOperation;
import org.apache.kafka.common.metrics.Metrics;
import org.apache.kafka.common.protocol.ApiKeys;
import org.apache.kafka.common.resource.PatternType;
import org.apache.kafka.common.resource.ResourcePattern;
import org.apache.kafka.common.resource.ResourceType;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.SecurityProtocol;
import org.apache.kafka.server.authorizer.Action;
import org.apache.kafka.server.authorizer.AuthorizableRequestContext;
import org.apache.kafka.server.authorizer.AuthorizationResult;
import org.junit.jupiter.api.Test;

class OAuthBearerClaimsAuthorizerTest {

	static OAuthBearerClaimsAuthorizer authorizer(Map<String, String> extra) {
		Map<String, Object> configs = new HashMap<>(Map.of("node.id", "1", "super.users", "User:admin"));
		configs.putAll(extra);
		OAuthBearerClaimsAuthorizer authorizer = new OAuthBearerClaimsAuthorizer();
		authorizer.configure(configs);
		withPluginMetrics(authorizer);
		authorizer.completeInitialLoad();
		return authorizer;
	}

	// Kafka 4.x brokers hand StandardAuthorizer its metrics before use (KIP-877); 3.x has no such API.
	static void withPluginMetrics(OAuthBearerClaimsAuthorizer authorizer) {
		try {
			Class<?> pluginMetrics = Class.forName("org.apache.kafka.common.metrics.PluginMetrics");
			Object metrics = Class.forName("org.apache.kafka.common.metrics.internals.PluginMetricsImpl")
				.getConstructor(Metrics.class, Map.class).newInstance(new Metrics(), Map.of());
			authorizer.getClass().getMethod("withPluginMetrics", pluginMetrics).invoke(authorizer, metrics);
		} catch (ClassNotFoundException e) {
			// Kafka 3.x
		} catch (ReflectiveOperationException e) {
			throw new IllegalStateException(e);
		}
	}

	/** A principal whose token has kafka-allowed-topics [orders, payments] and the given kafka-policy (null: no claim). */
	static KafkaPrincipal alice(String policyJson) {
		String claims = "{\"sub\":\"alice\",\"kafka-allowed-topics\":[\"orders\",\"payments\"]"
			+ (null == policyJson ? "" : ",\"kafka-policy\":" + policyJson) + "}";
		return new OAuthBearerClaimsPrincipal("alice", TokenPolicy.parse(jwt(claims), Long.MAX_VALUE));
	}

	static final String PRODUCER_POLICY = "[{\"id\":\"rule1\",\"rule\":\"contains(token.\\\"kafka-allowed-topics\\\", kafka.topic_name)"
		+ " && contains(['WRITE','DESCRIBE'], kafka.operation)\"}]";

	static AuthorizableRequestContext context(KafkaPrincipal principal) {
		return new AuthorizableRequestContext() {
			@Override public String listenerName() { return "PUBLIC"; }
			@Override public SecurityProtocol securityProtocol() { return SecurityProtocol.SASL_PLAINTEXT; }
			@Override public KafkaPrincipal principal() { return principal; }
			@Override public InetAddress clientAddress() { return InetAddress.getLoopbackAddress(); }
			@Override public int requestType() { return ApiKeys.PRODUCE.id; }
			@Override public int requestVersion() { return 9; }
			@Override public String clientId() { return "alice-producer"; }
			@Override public int correlationId() { return 1; }
		};
	}

	static Action action(AclOperation op, ResourceType type, String name) {
		return new Action(op, new ResourcePattern(type, name, PatternType.LITERAL), 1, true, true);
	}

	static Action topic(AclOperation op, String name) {
		return action(op, ResourceType.TOPIC, name);
	}

	static AuthorizationResult authorize(OAuthBearerClaimsAuthorizer authorizer, KafkaPrincipal principal, Action action) {
		return authorizer.authorize(context(principal), List.of(action)).get(0);
	}

	@Test
	void policyDecidesTopicAccess() {
		OAuthBearerClaimsAuthorizer authorizer = authorizer(Map.of());
		KafkaPrincipal alice = alice(PRODUCER_POLICY);

		assertEquals(ALLOWED, authorize(authorizer, alice, topic(WRITE, "orders")));
		assertEquals(ALLOWED, authorize(authorizer, alice, topic(DESCRIBE, "payments")));
		assertEquals(DENIED, authorize(authorizer, alice, topic(READ, "orders")));
		assertEquals(DENIED, authorize(authorizer, alice, topic(WRITE, "audit")));
	}

	@Test
	void policyDecidesEverythingEvenWhenAclsWouldAllow() {
		OAuthBearerClaimsAuthorizer open = authorizer(Map.of("allow.everyone.if.no.acl.found", "true"));
		KafkaPrincipal alice = alice(PRODUCER_POLICY);
		assertEquals(DENIED, authorize(open, alice, topic(WRITE, "audit")));
		assertEquals(DENIED, authorize(open, alice, action(READ, ResourceType.GROUP, "g")));
		assertEquals(DENIED, authorize(open, alice, action(IDEMPOTENT_WRITE, ResourceType.CLUSTER, "kafka-cluster")));
	}

	@Test
	void rulesSeeTheRequestContext() {
		OAuthBearerClaimsAuthorizer authorizer = authorizer(Map.of());
		KafkaPrincipal alice = alice("[{\"engine\":\"cel\",\"rule\":\"kafka.request == 'PRODUCE' && kafka.request_version == 9"
			+ " && kafka.listener == 'PUBLIC' && kafka.security_protocol == 'SASL_PLAINTEXT' && kafka.client_id == 'alice-producer'"
			+ " && kafka.client_address == '127.0.0.1' && kafka.principal == 'User:alice' && kafka.pattern_type == 'LITERAL'"
			+ " && kafka.resource_type == 'GROUP' && kafka.resource_name == 'g' && kafka.topic_name == null && !kafka.by_resource_type\"}]");
		assertEquals(ALLOWED, authorize(authorizer, alice, action(READ, ResourceType.GROUP, "g")));
	}

	@Test
	void batchesKeepOrder() {
		OAuthBearerClaimsAuthorizer authorizer = authorizer(Map.of());
		List<AuthorizationResult> results = authorizer.authorize(context(alice(PRODUCER_POLICY)), List.of(
			action(READ, ResourceType.GROUP, "g"), topic(WRITE, "orders"), topic(WRITE, "audit"), topic(DESCRIBE, "payments")));
		assertEquals(List.of(DENIED, ALLOWED, DENIED, ALLOWED), results);
	}

	@Test
	void principalsWithoutAPolicyGoToAcls() {
		OAuthBearerClaimsAuthorizer strict = authorizer(Map.of());
		assertEquals(DENIED, authorize(strict, alice(null), topic(WRITE, "orders")));
		assertEquals(DENIED, authorize(strict, new KafkaPrincipal(KafkaPrincipal.USER_TYPE, "bob"), topic(WRITE, "orders")));
		assertEquals(ALLOWED, authorize(strict, new KafkaPrincipal(KafkaPrincipal.USER_TYPE, "admin"), topic(WRITE, "orders")));

		OAuthBearerClaimsAuthorizer open = authorizer(Map.of("allow.everyone.if.no.acl.found", "true"));
		assertEquals(ALLOWED, authorize(open, alice(null), topic(WRITE, "orders")));
	}

	@Test
	void missingPolicyIsConfigurable() {
		KafkaPrincipal bob = new KafkaPrincipal(KafkaPrincipal.USER_TYPE, "bob");

		OAuthBearerClaimsAuthorizer allow = authorizer(Map.of(OAuthBearerClaimsAuthorizer.MISSING_CONFIG, "allow"));
		assertEquals(ALLOWED, authorize(allow, alice(null), topic(WRITE, "audit")));
		assertEquals(ALLOWED, authorize(allow, alice(null), action(READ, ResourceType.GROUP, "g")));
		assertEquals(ALLOWED, allow.authorizeByResourceType(context(alice(null)), WRITE, ResourceType.TOPIC));
		assertEquals(DENIED, authorize(allow, alice(PRODUCER_POLICY), topic(WRITE, "audit")), "a policy still decides");
		assertEquals(DENIED, authorize(allow, bob, topic(WRITE, "orders")), "other mechanisms stay on ACLs");

		OAuthBearerClaimsAuthorizer deny = authorizer(Map.of(OAuthBearerClaimsAuthorizer.MISSING_CONFIG, "DENY", "allow.everyone.if.no.acl.found", "true"));
		assertEquals(DENIED, authorize(deny, alice(null), topic(WRITE, "orders")));
		assertEquals(DENIED, deny.authorizeByResourceType(context(alice(null)), WRITE, ResourceType.TOPIC));
		assertEquals(ALLOWED, authorize(deny, bob, topic(WRITE, "orders")), "other mechanisms stay on ACLs");

		org.junit.jupiter.api.Assertions.assertThrows(org.apache.kafka.common.config.ConfigException.class,
			() -> authorizer(Map.of(OAuthBearerClaimsAuthorizer.MISSING_CONFIG, "permit")));
	}

	@Test
	void idempotentProducerCheckWithoutTopicName() {
		OAuthBearerClaimsAuthorizer authorizer = authorizer(Map.of());
		// rule1 cannot match a null topic_name, but the policy has allow rules and writes are checked per topic.
		assertEquals(ALLOWED, authorizer.authorizeByResourceType(context(alice(PRODUCER_POLICY)), WRITE, ResourceType.TOPIC));
		assertEquals(DENIED, authorizer.authorizeByResourceType(context(alice(PRODUCER_POLICY)), READ, ResourceType.TOPIC));
		assertEquals(DENIED, authorizer.authorizeByResourceType(context(alice("[]")), WRITE, ResourceType.TOPIC));
		assertEquals(DENIED, authorizer.authorizeByResourceType(context(alice(
			"[{\"rule\":\"`true`\"},{\"effect\":\"deny\",\"rule\":\"kafka.by_resource_type\"}]")), WRITE, ResourceType.TOPIC),
			"a matching deny rule is respected");
		assertEquals(ALLOWED, authorizer.authorizeByResourceType(context(alice(
			"[{\"engine\":\"cel\",\"rule\":\"kafka.by_resource_type && kafka.operation == 'READ'\"}]")), READ, ResourceType.TOPIC));
		assertEquals(DENIED, authorizer.authorizeByResourceType(context(alice(null)), WRITE, ResourceType.TOPIC), "ACLs: none");
	}
}
