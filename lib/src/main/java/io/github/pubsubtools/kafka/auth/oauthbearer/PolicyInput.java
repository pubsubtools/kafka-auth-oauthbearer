package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.util.HashMap;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * The document a rule is evaluated against: {"kafka": facts about the request, "token": the token's claims}.
 * Each engine reads the form it needs; both are built at most once per evaluation.
 */
final class PolicyInput {
	static final ObjectMapper MAPPER = new ObjectMapper();

	private final Map<String, Object> kafka;
	private final TokenPolicy.TokenClaims token;
	private JsonNode json;
	private Map<String, Object> variables;

	PolicyInput(Map<String, Object> kafka, TokenPolicy.TokenClaims token) {
		this.kafka = kafka;
		this.token = token;
	}

	/** For JMESPath. */
	JsonNode json() {
		if (null == json) {
			ObjectNode doc = MAPPER.createObjectNode();
			doc.set("kafka", MAPPER.valueToTree(kafka));
			doc.set("token", token.json());
			json = doc;
		}
		return json;
	}

	/** For CEL: variables kafka and token, as maps. */
	Map<String, Object> variables() {
		if (null == variables) {
			Map<String, Object> vars = new HashMap<>();
			vars.put("kafka", kafka);
			vars.put("token", token.map());
			variables = vars;
		}
		return variables;
	}
}
