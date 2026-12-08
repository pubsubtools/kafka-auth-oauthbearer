package io.github.pubsubtools.kafka.auth.oauthbearer;

import static io.github.pubsubtools.kafka.auth.oauthbearer.Tokens.jwt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

class TokenPolicyTest {

	static TokenPolicy policy(String rulesJson) {
		return policy(rulesJson, "");
	}

	/** A token with kafka-policy=rulesJson and the extra claims (a JSON fragment starting with a comma). */
	static TokenPolicy policy(String rulesJson, String extraClaims) {
		return TokenPolicy.parse(jwt("{\"sub\":\"alice\",\"kafka-policy\":" + rulesJson + extraClaims + "}"), Long.MAX_VALUE);
	}

	static Map<String, Object> topic(String operation, String name) {
		return facts(operation, "TOPIC", name);
	}

	static Map<String, Object> facts(String operation, String resourceType, String name) {
		Map<String, Object> kafka = new HashMap<>();
		kafka.put("operation", operation);
		kafka.put("resource_type", resourceType);
		kafka.put("resource_name", name);
		kafka.put("topic_name", "TOPIC".equals(resourceType) ? name : null);
		kafka.put("client_id", "producer-1");
		return kafka;
	}

	static boolean allowed(TokenPolicy policy, Map<String, Object> kafka) {
		return policy.decide(kafka).allowed();
	}

	static final String ALLOWED_TOPICS = ",\"kafka-allowed-topics\":[\"orders\",\"payments\"]";

	@Test
	void jmesPathRuleReadsKafkaAndTokenClaims() {
		TokenPolicy policy = policy("[{\"id\":\"rule1\",\"rule\":\"contains(token.\\\"kafka-allowed-topics\\\", kafka.topic_name)\"}]", ALLOWED_TOPICS);

		TokenPolicy.Decision decision = policy.decide(topic("WRITE", "orders"));
		assertTrue(decision.allowed());
		assertEquals("rule1", decision.ruleId());
		assertFalse(allowed(policy, topic("WRITE", "audit")));
	}

	@Test
	void celRuleReadsKafkaAndTokenClaims() {
		TokenPolicy policy = policy("[{\"engine\":\"cel\",\"rule\":\"kafka.topic_name in token['kafka-allowed-topics']\"}]", ALLOWED_TOPICS);

		assertTrue(allowed(policy, topic("WRITE", "payments")));
		assertFalse(allowed(policy, topic("WRITE", "audit")));
	}

	@Test
	void regexInBothEngines() {
		TokenPolicy jmes = policy("[{\"rule\":\"matches(kafka.topic_name, '^team-a-')\"}]");
		TokenPolicy cel = policy("[{\"engine\":\"cel\",\"rule\":\"kafka.topic_name.matches('^team-a-')\"}]");
		for (TokenPolicy policy : new TokenPolicy[] {jmes, cel}) {
			assertTrue(allowed(policy, topic("WRITE", "team-a-orders")), policy.toString());
			assertFalse(allowed(policy, topic("WRITE", "team-b-orders")), policy.toString());
		}
	}

	@Test
	void topicsPrefixedBySubAndADot() {
		TokenPolicy jmes = policy("[{\"rule\":\"starts_with(kafka.topic_name, join('', [token.sub, '.']))\"}]");
		TokenPolicy cel = policy("[{\"engine\":\"cel\",\"rule\":\"kafka.resource_type == 'TOPIC' && kafka.topic_name.startsWith(token.sub + '.')\"}]");
		for (TokenPolicy policy : new TokenPolicy[] {jmes, cel}) {
			assertTrue(allowed(policy, topic("WRITE", "alice.orders")), policy.toString());
			assertTrue(allowed(policy, topic("WRITE", "alice.orders.eu")), policy.toString());
			assertFalse(allowed(policy, topic("WRITE", "alice")), policy.toString());
			assertFalse(allowed(policy, topic("WRITE", "aliceX.orders")), policy.toString());
			assertFalse(allowed(policy, topic("WRITE", "bob.orders")), policy.toString());
			assertFalse(allowed(policy, facts("READ", "GROUP", "alice.g")), policy.toString());
		}
	}

	@Test
	void rulesCanUseEveryRequestFact() {
		TokenPolicy policy = policy("[{\"engine\":\"cel\",\"rule\":\"kafka.operation in ['WRITE','DESCRIBE'] && kafka.client_id == token.sub + '-producer'\"}]");
		Map<String, Object> kafka = topic("WRITE", "orders");
		kafka.put("client_id", "alice-producer");
		assertTrue(allowed(policy, kafka));
		assertFalse(allowed(policy, topic("WRITE", "orders")), "other client id");
	}

	@Test
	void denyRulesWinOverAllowRules() {
		TokenPolicy policy = policy("["
			+ "{\"id\":\"everything\",\"rule\":\"`true`\"},"
			+ "{\"id\":\"no-internal\",\"effect\":\"deny\",\"engine\":\"cel\",\"rule\":\"kafka.resource_type == 'TOPIC' && kafka.topic_name.startsWith('_')\"}"
			+ "]");

		TokenPolicy.Decision denied = policy.decide(topic("WRITE", "_schemas"));
		assertFalse(denied.allowed());
		assertEquals("no-internal", denied.ruleId());
		assertTrue(allowed(policy, topic("WRITE", "orders")));
		assertTrue(allowed(policy, facts("READ", "GROUP", "g")), "the deny rule guards the null topic_name");
	}

	@Test
	void nothingIsAllowedUnlessARuleAllowsIt() {
		assertFalse(allowed(policy("[]"), topic("WRITE", "orders")));
		TokenPolicy denyOnly = policy("[{\"effect\":\"deny\",\"rule\":\"kafka.topic_name == 'x'\"}]");
		TokenPolicy.Decision decision = denyOnly.decide(topic("WRITE", "orders"));
		assertFalse(decision.allowed());
		assertNull(decision.ruleId());
	}

	@Test
	void policyAsAJsonString() {
		TokenPolicy policy = policy("\"[{\\\"rule\\\":\\\"kafka.topic_name == 'orders'\\\"}]\"");
		assertTrue(policy.present());
		assertTrue(allowed(policy, topic("WRITE", "orders")));
	}

	@Test
	void effectAndEngineAreCaseInsensitive() {
		assertTrue(allowed(policy("[{\"effect\":\"ALLOW\",\"engine\":\"JMESPath\",\"rule\":\"`true`\"}]"), topic("WRITE", "orders")));
	}

	@Test
	void noClaimMeansNoPolicy() {
		TokenPolicy policy = TokenPolicy.parse(jwt("{\"sub\":\"alice\"}"), Long.MAX_VALUE);
		assertFalse(policy.present());
		assertFalse(TokenPolicy.parse(jwt("{\"sub\":\"alice\",\"kafka-policy\":null}"), Long.MAX_VALUE).present());
	}

	@Test
	void anInvalidRuleDeniesEverything() {
		String allowAll = "{\"rule\":\"`true`\"},";
		for (String bad : new String[] {
				"{\"engine\":\"jmsespath\",\"rule\":\"`true`\"}",
				"{\"effect\":\"permit\",\"rule\":\"`true`\"}",
				"{\"rule\":\"contains(\"}",
				"{\"engine\":\"cel\",\"rule\":\"kafka.topic_name ==\"}",
				"{\"id\":\"no-expression\"}",
				"\"not-an-object\""}) {
			TokenPolicy policy = policy("[" + allowAll + bad + "]");
			assertTrue(policy.present(), bad);
			TokenPolicy.Decision decision = policy.decide(topic("WRITE", "orders"));
			assertFalse(decision.allowed(), bad);
			assertTrue(decision.reason().startsWith("invalid policy"), decision.reason());
		}
		for (String bad : new String[] {"{}", "42", "\"not json\""}) {
			assertFalse(allowed(policy(bad), topic("WRITE", "orders")), bad);
		}
		assertFalse(allowed(TokenPolicy.parse("not-a-jwt", Long.MAX_VALUE), topic("WRITE", "orders")));
	}

	@Test
	void failingDenyRuleDenies() {
		// null.startsWith() is a CEL evaluation error; matches() on null is a JMESPath type error.
		for (String deny : new String[] {
				"{\"effect\":\"deny\",\"engine\":\"cel\",\"rule\":\"kafka.topic_name.startsWith('_')\"}",
				"{\"effect\":\"deny\",\"rule\":\"matches(kafka.topic_name, '^_')\"}"}) {
			TokenPolicy policy = policy("[{\"rule\":\"`true`\"}," + deny + "]");
			assertTrue(allowed(policy, topic("WRITE", "orders")), deny);
			assertFalse(allowed(policy, facts("READ", "GROUP", "g")), deny);
		}
	}

	@Test
	void failingAllowRuleDoesNotAllow() {
		TokenPolicy policy = policy("[{\"engine\":\"cel\",\"rule\":\"kafka.topic_name.startsWith('o')\"}, {\"rule\":\"kafka.resource_type == 'GROUP'\"}]");
		assertTrue(allowed(policy, topic("WRITE", "orders")));
		assertTrue(allowed(policy, facts("READ", "GROUP", "g")), "the next rule still applies");
		assertFalse(allowed(policy, facts("READ", "CLUSTER", "kafka-cluster")));
	}

	@Test
	void decisionsAreMemoizedPerRequestFacts() {
		TokenPolicy policy = policy("[{\"rule\":\"kafka.topic_name == 'orders'\"}]");
		for (int i = 0; i < 3; i++) {
			assertTrue(allowed(policy, topic("WRITE", "orders")));
		}
		assertEquals(1, policy.memoized());
		for (int i = 0; i < TokenPolicy.MAX_MEMOIZED + 10; i++) {
			assertFalse(allowed(policy, topic("WRITE", "t" + i)));
		}
		assertEquals(TokenPolicy.MAX_MEMOIZED, policy.memoized());
		assertTrue(allowed(policy, topic("WRITE", "orders")));
	}

	static TokenPolicy policy(String rulesJson, TokenPolicy.Defaults defaults) {
		return TokenPolicy.parse(jwt("{\"sub\":\"alice\",\"kafka-policy\":" + rulesJson + "}"), Long.MAX_VALUE, defaults);
	}

	@Test
	void noMatchCanAllow() {
		TokenPolicy.Defaults allowUnmatched = new TokenPolicy.Defaults(TokenPolicy.Effect.ALLOW, TokenPolicy.Effect.ALLOW);
		TokenPolicy blocklist = policy("[{\"effect\":\"deny\",\"rule\":\"kafka.topic_name == 'orders'\"}]", allowUnmatched);

		assertFalse(allowed(blocklist, topic("WRITE", "orders")));
		TokenPolicy.Decision decision = blocklist.decide(topic("WRITE", "payments"));
		assertTrue(decision.allowed());
		assertNull(decision.ruleId());
		assertFalse(allowed(policy("[{\"engine\":\"nope\",\"rule\":\"x\"}]", allowUnmatched), topic("WRITE", "payments")),
			"an invalid policy still denies everything");
	}

	@Test
	void ruleEffectDefaultIsConfigurable() {
		TokenPolicy.Defaults denyByDefault = new TokenPolicy.Defaults(TokenPolicy.Effect.DENY, TokenPolicy.Effect.ALLOW);
		TokenPolicy policy = policy("[{\"rule\":\"kafka.topic_name == 'orders'\"},{\"effect\":\"allow\",\"rule\":\"kafka.topic_name == 'audit'\"}]", denyByDefault);

		assertFalse(allowed(policy, topic("WRITE", "orders")), "a rule without effect now denies");
		assertTrue(allowed(policy, topic("WRITE", "audit")));
		assertTrue(allowed(policy, topic("WRITE", "payments")));
	}

	@Test
	void defaultsFromConfigs() {
		assertEquals(TokenPolicy.Defaults.DEFAULT, TokenPolicy.Defaults.from(Map.of()));
		assertEquals(new TokenPolicy.Defaults(TokenPolicy.Effect.DENY, TokenPolicy.Effect.ALLOW), TokenPolicy.Defaults.from(Map.of(
			TokenPolicy.Defaults.RULE_EFFECT_CONFIG, "Deny", TokenPolicy.Defaults.NO_MATCH_CONFIG, " allow ")));
		org.junit.jupiter.api.Assertions.assertThrows(org.apache.kafka.common.config.ConfigException.class,
			() -> TokenPolicy.Defaults.from(Map.of(TokenPolicy.Defaults.NO_MATCH_CONFIG, "acl")));
	}

	@Test
	void hasAllowRules() {
		assertTrue(policy("[{\"rule\":\"`true`\"}]").hasAllowRules());
		assertFalse(policy("[{\"effect\":\"deny\",\"rule\":\"`true`\"}]").hasAllowRules());
		assertFalse(policy("[{\"rule\":\"`true`\"},{\"engine\":\"nope\",\"rule\":\"x\"}]").hasAllowRules());
	}

	@Test
	void tokenIdIsTheJtiOrAHash() {
		assertEquals("abc-123", TokenPolicy.parse(jwt("{\"sub\":\"alice\",\"jti\":\"abc-123\"}"), Long.MAX_VALUE).tokenId());

		String jwt = jwt("{\"sub\":\"alice\"}");
		String id = TokenPolicy.parse(jwt, Long.MAX_VALUE).tokenId();
		assertTrue(id.matches("sha256:[0-9a-f]{12}"), id);
		assertEquals(id, TokenPolicy.parse(jwt, Long.MAX_VALUE).tokenId(), "the same token, the same id");
		assertFalse(id.equals(TokenPolicy.parse(jwt("{\"sub\":\"bob\"}"), Long.MAX_VALUE).tokenId()));
	}

	@Test
	void eachSourceIsNewOnce() {
		TokenPolicy policy = policy("[]");
		assertTrue(policy.newSource("10.0.0.1|app-a|PUBLIC"));
		assertFalse(policy.newSource("10.0.0.1|app-a|PUBLIC"));
		assertTrue(policy.newSource("10.0.0.2|app-a|PUBLIC"));
		for (int i = 0; i < TokenPolicy.MAX_SOURCES; i++) {
			policy.newSource("10.1.0." + i);
		}
		assertFalse(policy.newSource("10.2.0.1"), "bounded");
	}

	/** The README's client_id and topic name prefix example, in both engines. */
	static final String PREFIX_CEL = "[{\"id\":\"client-id-prefix\",\"effect\":\"deny\",\"engine\":\"cel\",\"rule\":\"!kafka.client_id.startsWith(token['kafka-prefix'] + '-')\"},"
		+ "{\"id\":\"topic-prefix\",\"effect\":\"deny\",\"engine\":\"cel\",\"rule\":\"kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && !kafka.topic_name.startsWith(token['kafka-prefix'] + '.')\"},"
		+ "{\"id\":\"everything-else\",\"rule\":\"`true`\"}]";
	static final String PREFIX_JMESPATH = "[{\"id\":\"client-id-prefix\",\"effect\":\"deny\",\"rule\":\"!starts_with(kafka.client_id, join('', [token.\\\"kafka-prefix\\\", '-']))\"},"
		+ "{\"id\":\"topic-prefix\",\"effect\":\"deny\",\"rule\":\"kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && !starts_with(kafka.topic_name, join('', [token.\\\"kafka-prefix\\\", '.']))\"},"
		+ "{\"id\":\"everything-else\",\"rule\":\"`true`\"}]";

	static Map<String, Object> request(String clientId, String resourceType, String name, boolean byResourceType) {
		Map<String, Object> kafka = facts("WRITE", resourceType, name);
		kafka.put("client_id", clientId);
		kafka.put("by_resource_type", byResourceType);
		return kafka;
	}

	@Test
	void clientIdAndTopicPrefixes() {
		for (String rules : new String[] { PREFIX_CEL, PREFIX_JMESPATH }) {
			TokenPolicy policy = policy(rules, ",\"kafka-prefix\":\"orders\"");
			assertTrue(allowed(policy, request("orders-producer-1", "TOPIC", "orders.events", false)), rules);
			assertTrue(allowed(policy, request("orders-producer-1", "TOPIC", null, true)), "idempotent producer check: " + rules);
			assertTrue(allowed(policy, request("orders-producer-1", "GROUP", "any-group", false)), rules);
			assertEquals("topic-prefix", policy.decide(request("orders-producer-1", "TOPIC", "payments.events", false)).ruleId(), rules);
			assertEquals("client-id-prefix", policy.decide(request("payments-app", "TOPIC", "orders.events", false)).ruleId(), rules);
			assertFalse(allowed(policy, request("ordersx-app", "TOPIC", "orders.events", false)), rules);
			assertFalse(allowed(policy, request(null, "TOPIC", "orders.events", false)), "no client.id: " + rules);
		}
	}
}
