package io.github.pubsubtools.kafka.auth.oauthbearer;

import static io.github.pubsubtools.kafka.auth.oauthbearer.Tokens.token;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.Map;

import javax.security.sasl.SaslServer;

import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.PlaintextAuthenticationContext;
import org.apache.kafka.common.security.auth.SaslAuthenticationContext;
import org.apache.kafka.common.security.auth.SecurityProtocol;
import org.apache.kafka.common.security.oauthbearer.OAuthBearerToken;
import org.junit.jupiter.api.Test;

class OAuthBearerClaimsPrincipalBuilderTest {
	static final String POLICY = "{\"sub\":\"alice\",\"kafka-policy\":[{\"rule\":\"kafka.topic_name == 'orders'\"}]}";

	static SaslAuthenticationContext sasl(String mechanism, String authorizationId, Object token) {
		SaslServer server = new SaslServer() {
			@Override public String getMechanismName() { return mechanism; }
			@Override public byte[] evaluateResponse(byte[] response) { return new byte[0]; }
			@Override public boolean isComplete() { return true; }
			@Override public String getAuthorizationID() { return authorizationId; }
			@Override public byte[] unwrap(byte[] incoming, int offset, int len) { return incoming; }
			@Override public byte[] wrap(byte[] outgoing, int offset, int len) { return outgoing; }
			@Override public Object getNegotiatedProperty(String propName) {
				return OAuthBearerClaimsPrincipalBuilder.TOKEN_PROPERTY.equals(propName) ? token : null;
			}
			@Override public void dispose() { }
		};
		return new SaslAuthenticationContext(server, SecurityProtocol.SASL_PLAINTEXT, InetAddress.getLoopbackAddress(), "PUBLIC");
	}

	static OAuthBearerClaimsPrincipalBuilder builder() {
		OAuthBearerClaimsPrincipalBuilder builder = new OAuthBearerClaimsPrincipalBuilder();
		builder.configure(Map.of());
		return builder;
	}

	@Test
	void oauthBearerSessionCarriesThePolicy() {
		KafkaPrincipal principal = builder().build(sasl("OAUTHBEARER", "alice", token("alice", POLICY, Long.MAX_VALUE)));

		OAuthBearerClaimsPrincipal claims = assertInstanceOf(OAuthBearerClaimsPrincipal.class, principal);
		assertEquals("User:alice", principal.toString());
		assertTrue(claims.policy().decide(TokenPolicyTest.topic("WRITE", "orders")).allowed());
		assertFalse(claims.policy().decide(TokenPolicyTest.topic("WRITE", "payments")).allowed());
	}

	@Test
	void principalIsRebuiltPerRequestFromTheCache() {
		OAuthBearerClaimsPrincipalBuilder builder = builder();
		OAuthBearerToken token = token("alice", POLICY, Long.MAX_VALUE);

		OAuthBearerClaimsPrincipal first = (OAuthBearerClaimsPrincipal) builder.build(sasl("OAUTHBEARER", "alice", token));
		OAuthBearerClaimsPrincipal second = (OAuthBearerClaimsPrincipal) builder.build(sasl("OAUTHBEARER", "alice", token));

		assertEquals(first, second, "re-authentication requires the same principal");
		assertSame(first.policy(), second.policy());
	}

	@Test
	void connectionsShareTheCache() {
		// The broker creates a builder per SASL authentication: each connection and re-authentication
		OAuthBearerToken token = token("carol", POLICY, Long.MAX_VALUE);

		TokenPolicy first = ((OAuthBearerClaimsPrincipal) builder().build(sasl("OAUTHBEARER", "carol", token))).policy();
		TokenPolicy second = ((OAuthBearerClaimsPrincipal) builder().build(sasl("OAUTHBEARER", "carol", token))).policy();

		assertSame(first, second);
	}

	@Test
	void otherSessionsGetTheDefaultPrincipal() {
		OAuthBearerClaimsPrincipalBuilder builder = builder();

		KafkaPrincipal plain = builder.build(sasl("PLAIN", "bob", null));
		assertEquals(KafkaPrincipal.class, plain.getClass());
		assertEquals("User:bob", plain.toString());

		assertEquals(KafkaPrincipal.ANONYMOUS, builder.build(new PlaintextAuthenticationContext(InetAddress.getLoopbackAddress(), "PRIVATE")));
	}

	@Test
	void policyDefaultsComeFromTheBrokerConfig() {
		OAuthBearerClaimsPrincipalBuilder builder = new OAuthBearerClaimsPrincipalBuilder();
		builder.configure(Map.of(TokenPolicy.Defaults.RULE_EFFECT_CONFIG, "deny", TokenPolicy.Defaults.NO_MATCH_CONFIG, "allow"));

		TokenPolicy policy = ((OAuthBearerClaimsPrincipal) builder.build(sasl("OAUTHBEARER", "alice", token("alice", POLICY, Long.MAX_VALUE)))).policy();

		assertFalse(policy.decide(TokenPolicyTest.topic("WRITE", "orders")).allowed(), "the rule without effect denies");
		assertTrue(policy.decide(TokenPolicyTest.topic("WRITE", "payments")).allowed(), "unmatched is allowed");
	}

	@Test
	void serdeRoundTripsTheName() {
		OAuthBearerClaimsPrincipalBuilder builder = builder();
		KafkaPrincipal principal = builder.build(sasl("OAUTHBEARER", "alice", token("alice", POLICY, Long.MAX_VALUE)));

		KafkaPrincipal forwarded = builder.deserialize(builder.serialize(principal));

		assertEquals(KafkaPrincipal.USER_TYPE, forwarded.getPrincipalType());
		assertEquals("alice", forwarded.getName());
	}
}
