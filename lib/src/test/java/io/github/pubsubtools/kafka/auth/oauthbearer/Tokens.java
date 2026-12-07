package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;

import org.apache.kafka.common.security.oauthbearer.OAuthBearerToken;

final class Tokens {
	private Tokens() {
	}

	/** An unsigned compact JWT with the given payload JSON. */
	static String jwt(String payloadJson) {
		Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
		return b64.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
			+ b64.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8)) + ".";
	}

	static OAuthBearerToken token(String sub, String payloadJson, long lifetimeMs) {
		String value = jwt(payloadJson);
		return new OAuthBearerToken() {
			@Override public String value() { return value; }
			@Override public Set<String> scope() { return Set.of(); }
			@Override public long lifetimeMs() { return lifetimeMs; }
			@Override public String principalName() { return sub; }
			@Override public Long startTimeMs() { return null; }
		};
	}
}
