package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The kafka-policy claim of one token, compiled once and immutable for as long as the session uses that token.
 *
 * <pre>
 * "kafka-policy": [
 *   {"id": "no-internal", "effect": "deny",  "engine": "cel",      "rule": "kafka.topic_name.startsWith('_')"},
 *   {"id": "own-topics",  "effect": "allow", "engine": "jmespath", "rule": "contains(token.\"kafka-allowed-topics\", kafka.topic_name)"}
 * ]
 * </pre>
 *
 * Deny rules are evaluated first: any match denies. Then allow rules: any match allows. Otherwise denied, or allowed if
 * {@value Defaults#NO_MATCH_CONFIG}=allow. effect defaults to allow ({@value Defaults#RULE_EFFECT_CONFIG}), engine to jmespath. The claim may also be a string holding that JSON array.
 *
 * <p>Fails closed: a policy with an invalid rule (unknown engine or effect, missing or uncompilable rule) denies
 * everything. A rule that fails to evaluate counts as matched if it is a deny rule, and as not matched if it is an allow rule.
 *
 * <p>Decisions are memoized per request facts, so each distinct request is evaluated once per token.
 */
public final class TokenPolicy {
	public static final String CLAIM = "kafka-policy";

	private static final Logger log = LoggerFactory.getLogger(TokenPolicy.class);
	static final int MAX_MEMOIZED = 4096;
	static final int MAX_SOURCES = 256;

	private static final Map<String, Supplier<RuleEngine>> ENGINES = Map.of(
		JmesPathRuleEngine.NAME, Engines::jmesPath,
		CelRuleEngine.NAME, Engines::cel);

	// Engines are created on first use, so a missing engine library only fails the rules that use it.
	private static final class Engines {
		private static volatile RuleEngine jmesPath;
		private static volatile RuleEngine cel;

		static RuleEngine jmesPath() {
			if (null == jmesPath) {
				jmesPath = new JmesPathRuleEngine();
			}
			return jmesPath;
		}

		static RuleEngine cel() {
			if (null == cel) {
				cel = new CelRuleEngine();
			}
			return cel;
		}
	}

	public enum Effect { ALLOW, DENY }

	/** The effect of a rule without one, and the decision when no rule matches. */
	public record Defaults(Effect ruleEffect, Effect noMatch) {
		public static final Defaults DEFAULT = new Defaults(Effect.ALLOW, Effect.DENY);
		public static final String RULE_EFFECT_CONFIG = "oauthbearer.policy.rule.effect";
		public static final String NO_MATCH_CONFIG = "oauthbearer.policy.no.match";

		public static Defaults from(Map<String, ?> configs) {
			return new Defaults(
				Configs.enumValue(configs, RULE_EFFECT_CONFIG, Effect.class, DEFAULT.ruleEffect()),
				Configs.enumValue(configs, NO_MATCH_CONFIG, Effect.class, DEFAULT.noMatch()));
		}
	}

	record Rule(String id, Effect effect, RuleEngine.CompiledRule compiled) {
	}

	/** Why an action was allowed or denied: the matching rule's id, or null if none matched. */
	public record Decision(boolean allowed, String ruleId, String reason) {
		static Decision allow(String ruleId) {
			return new Decision(true, ruleId, "allowed by rule " + ruleId);
		}

		static Decision deny(String ruleId, String reason) {
			return new Decision(false, ruleId, reason);
		}
	}

	/** The token's claims, as JSON for JMESPath and as a map for CEL. */
	static final class TokenClaims {
		private final JsonNode json;
		private volatile Map<String, Object> map;

		TokenClaims(JsonNode json) {
			this.json = json;
		}

		JsonNode json() {
			return json;
		}

		Map<String, Object> map() {
			if (null == map) {
				map = PolicyInput.MAPPER.convertValue(json, new TypeReference<Map<String, Object>>() { });
			}
			return map;
		}
	}

	private final boolean present;
	private final String invalid;
	private final List<Rule> denyRules;
	private final List<Rule> allowRules;
	private final TokenClaims claims;
	private final Effect noMatch;
	private final long expiresAtMs;
	private final Map<Map<String, Object>, Decision> decisions = new ConcurrentHashMap<>();
	private final Set<String> sources = ConcurrentHashMap.newKeySet();
	private String tokenId = "?";

	private TokenPolicy(boolean present, String invalid, List<Rule> denyRules, List<Rule> allowRules, TokenClaims claims, Effect noMatch, long expiresAtMs) {
		this.present = present;
		this.invalid = invalid;
		this.denyRules = denyRules;
		this.allowRules = allowRules;
		this.claims = claims;
		this.noMatch = noMatch;
		this.expiresAtMs = expiresAtMs;
	}

	/** False if the token has no kafka-policy claim: the authorizer then falls back to ACLs. */
	public boolean present() {
		return present;
	}

	/** True if a valid policy has at least one allow rule. */
	public boolean hasAllowRules() {
		return null == invalid && !allowRules.isEmpty();
	}

	public long expiresAtMs() {
		return expiresAtMs;
	}

	/** The token's jti claim, or the start of its SHA-256: identifies it in logs without exposing it. */
	public String tokenId() {
		return tokenId;
	}

	/**
	 * Records where the token is used from, e.g. the client's address and client id.
	 * @return true the first time this source is seen, up to {@value #MAX_SOURCES} sources
	 */
	boolean newSource(String source) {
		return sources.size() < MAX_SOURCES && sources.add(source);
	}

	/**
	 * @param kafka facts about the request: the "kafka" object of the document the rules see
	 */
	public Decision decide(Map<String, Object> kafka) {
		if (null != invalid) {
			return Decision.deny(null, "invalid policy: " + invalid);
		}
		Decision decision = decisions.get(kafka);
		if (null != decision) {
			return decision;
		}
		decision = evaluate(new PolicyInput(kafka, claims));
		if (decisions.size() < MAX_MEMOIZED) {
			decisions.put(kafka, decision);
		}
		return decision;
	}

	private Decision evaluate(PolicyInput input) {
		for (Rule rule : denyRules) {
			try {
				if (rule.compiled().matches(input)) {
					return Decision.deny(rule.id(), "denied by rule " + rule.id());
				}
			} catch (Exception e) {
				log.warn("kafka-policy deny rule {} failed, denying: {}", rule.id(), e.toString());
				return Decision.deny(rule.id(), "deny rule " + rule.id() + " failed: " + e.getMessage());
			}
		}
		for (Rule rule : allowRules) {
			try {
				if (rule.compiled().matches(input)) {
					return Decision.allow(rule.id());
				}
			} catch (Exception e) {
				log.debug("kafka-policy allow rule {} failed, not allowing by it: {}", rule.id(), e.toString());
			}
		}
		return Effect.ALLOW == noMatch
			? new Decision(true, null, "no rule matched, allowed by " + Defaults.NO_MATCH_CONFIG)
			: Decision.deny(null, "no allow rule matched");
	}

	int memoized() {
		return decisions.size();
	}

	/**
	 * @param jwt         the compact JWT, already validated by the broker's OAUTHBEARER callback handler
	 * @param expiresAtMs when the token expires; the cache drops the entry after that
	 */
	public static TokenPolicy parse(String jwt, long expiresAtMs) {
		return parse(jwt, expiresAtMs, Defaults.DEFAULT);
	}

	public static TokenPolicy parse(String jwt, long expiresAtMs, Defaults defaults) {
		TokenPolicy policy = parseClaims(jwt, expiresAtMs, defaults);
		JsonNode jti = policy.claims.json().path("jti");
		policy.tokenId = jti.isTextual() ? jti.textValue() : sha256Prefix(jwt);
		return policy;
	}

	private static String sha256Prefix(String jwt) {
		try {
			byte[] hash = MessageDigest.getInstance("SHA-256").digest(jwt.getBytes(StandardCharsets.US_ASCII));
			return "sha256:" + HexFormat.of().formatHex(hash, 0, 6);
		} catch (Exception e) {
			return "?";
		}
	}

	private static TokenPolicy parseClaims(String jwt, long expiresAtMs, Defaults defaults) {
		JsonNode payload;
		try {
			String[] parts = jwt.split("\\.");
			if (parts.length < 2) {
				throw new IllegalArgumentException("not a compact JWT");
			}
			payload = PolicyInput.MAPPER.readTree(Base64.getUrlDecoder().decode(parts[1]));
		} catch (Exception e) {
			// The broker already validated the token, so this should not happen.
			return invalid("cannot read the token: " + e, PolicyInput.MAPPER.createObjectNode(), expiresAtMs);
		}
		TokenClaims claims = new TokenClaims(payload);

		JsonNode policy = payload.path(CLAIM);
		if (policy.isMissingNode() || policy.isNull()) {
			return new TokenPolicy(false, null, List.of(), List.of(), claims, defaults.noMatch(), expiresAtMs);
		}
		if (policy.isTextual()) {
			try {
				policy = PolicyInput.MAPPER.readTree(policy.textValue());
			} catch (Exception e) {
				return invalid(CLAIM + " is a string but not JSON: " + e.getMessage(), payload, expiresAtMs);
			}
		}
		if (!policy.isArray()) {
			return invalid(CLAIM + " must be an array of rules", payload, expiresAtMs);
		}

		List<Rule> deny = new ArrayList<>();
		List<Rule> allow = new ArrayList<>();
		for (int i = 0; i < policy.size(); i++) {
			JsonNode rule = policy.get(i);
			String id = rule.path("id").asText("rule" + i);
			try {
				Rule compiled = compile(id, rule, defaults.ruleEffect());
				(Effect.DENY == compiled.effect() ? deny : allow).add(compiled);
			} catch (Exception e) {
				return invalid("rule " + id + ": " + e.getMessage(), payload, expiresAtMs);
			}
		}
		return new TokenPolicy(true, null, List.copyOf(deny), List.copyOf(allow), claims, defaults.noMatch(), expiresAtMs);
	}

	private static Rule compile(String id, JsonNode rule, Effect defaultEffect) throws Exception {
		if (!rule.isObject()) {
			throw new IllegalArgumentException("not an object");
		}
		String expression = rule.path("rule").asText("");
		if (expression.isBlank()) {
			throw new IllegalArgumentException("no rule expression");
		}
		Effect effect;
		try {
			effect = rule.hasNonNull("effect") ? Effect.valueOf(rule.get("effect").asText().toUpperCase(Locale.ROOT)) : defaultEffect;
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("unknown effect '" + rule.path("effect").asText() + "', expected allow or deny");
		}
		String engineName = rule.path("engine").asText(JmesPathRuleEngine.NAME).toLowerCase(Locale.ROOT);
		Supplier<RuleEngine> engine = ENGINES.get(engineName);
		if (null == engine) {
			throw new IllegalArgumentException("unknown engine '" + engineName + "', expected one of " + ENGINES.keySet());
		}
		try {
			return new Rule(id, effect, engine.get().compile(expression));
		} catch (LinkageError e) {
			throw new IllegalStateException("engine " + engineName + " is not installed: " + e);
		}
	}

	private static TokenPolicy invalid(String reason, JsonNode payload, long expiresAtMs) {
		log.warn("Invalid {} claim, denying everything for this token: {}", CLAIM, reason);
		return new TokenPolicy(true, reason, List.of(), List.of(), new TokenClaims(payload), Effect.DENY, expiresAtMs);
	}

	@Override
	public String toString() {
		if (!present) {
			return "TokenPolicy(absent)";
		}
		if (null != invalid) {
			return "TokenPolicy(invalid: " + invalid + ")";
		}
		return "TokenPolicy(deny=" + denyRules.stream().map(Rule::id).toList() + ", allow=" + allowRules.stream().map(Rule::id).toList() + ")";
	}
}
