package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.security.auth.callback.Callback;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.login.AppConfigurationEntry;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.kafka.common.security.auth.AuthenticateCallbackHandler;
import org.apache.kafka.common.security.auth.SaslExtensionsCallback;
import org.apache.kafka.common.security.oauthbearer.OAuthBearerToken;
import org.apache.kafka.common.security.oauthbearer.OAuthBearerTokenCallback;

/**
 * Client-side sasl.login.callback.handler.class minting unsigned (alg none) JWTs, which the broker's default unsecured
 * OAUTHBEARER validator accepts. JAAS option "claims": base64url JSON object of the claims (sub required).
 * Unlike Kafka's unsecured login handler, claims can have any JSON value.
 */
public class UnsignedJwtLoginCallbackHandler implements AuthenticateCallbackHandler {
	private static final ObjectMapper MAPPER = new ObjectMapper();
	private Map<String, Object> claims;

	static String claimsOption(Map<String, Object> claims) {
		try {
			return Base64.getUrlEncoder().withoutPadding().encodeToString(MAPPER.writeValueAsBytes(claims));
		} catch (Exception e) {
			throw new IllegalArgumentException(e);
		}
	}

	@Override
	@SuppressWarnings("unchecked")
	public void configure(Map<String, ?> configs, String saslMechanism, List<AppConfigurationEntry> jaasConfigEntries) {
		String option = (String) jaasConfigEntries.get(0).getOptions().get("claims");
		try {
			claims = MAPPER.readValue(Base64.getUrlDecoder().decode(option), Map.class);
		} catch (Exception e) {
			throw new IllegalArgumentException("JAAS option claims must be base64url JSON", e);
		}
	}

	@Override
	public void handle(Callback[] callbacks) throws UnsupportedCallbackException {
		for (Callback callback : callbacks) {
			if (callback instanceof OAuthBearerTokenCallback tokenCallback) {
				tokenCallback.token(token());
			} else if (!(callback instanceof SaslExtensionsCallback)) {
				throw new UnsupportedCallbackException(callback);
			}
		}
	}

	private OAuthBearerToken token() {
		long now = System.currentTimeMillis();
		long lifetimeMs = now + 3_600_000;
		Map<String, Object> payload = new LinkedHashMap<>(claims);
		payload.put("iat", now / 1000.0);
		payload.put("exp", lifetimeMs / 1000.0);
		String sub = (String) claims.get("sub");
		String value = encode(Map.of("alg", "none")) + "." + encode(payload) + ".";
		return new OAuthBearerToken() {
			@Override public String value() { return value; }
			@Override public Set<String> scope() { return Set.of(); }
			@Override public long lifetimeMs() { return lifetimeMs; }
			@Override public String principalName() { return sub; }
			@Override public Long startTimeMs() { return now; }
		};
	}

	private static String encode(Map<String, Object> json) {
		try {
			return Base64.getUrlEncoder().withoutPadding().encodeToString(MAPPER.writeValueAsString(json).getBytes(StandardCharsets.UTF_8));
		} catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}

	@Override
	public void close() {
	}
}
