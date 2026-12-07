package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.util.Map;

import javax.security.sasl.SaslServer;

import org.apache.kafka.common.Configurable;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.security.auth.AuthenticationContext;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.KafkaPrincipalBuilder;
import org.apache.kafka.common.security.auth.KafkaPrincipalSerde;
import org.apache.kafka.common.security.auth.SaslAuthenticationContext;
import org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder;
import org.apache.kafka.common.security.oauthbearer.OAuthBearerToken;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;

/**
 * principal.builder.class: for OAUTHBEARER sessions, builds an {@link OAuthBearerClaimsPrincipal} carrying the token's
 * compiled {@value TokenPolicy#CLAIM} claim. Every other session gets the default principal.
 *
 * <p>Kerberos principal mapping is not supported: GSSAPI sessions would fail.
 */
public class OAuthBearerClaimsPrincipalBuilder implements KafkaPrincipalBuilder, KafkaPrincipalSerde, Configurable {
	// OAuthBearerSaslServer's negotiated property holding the validated token (a private constant there).
	static final String TOKEN_PROPERTY = "OAUTHBEARER.token";
	private static final String MECHANISM = "OAUTHBEARER";
	private static final String SSL_PRINCIPAL_MAPPING_RULES_CONFIG = "ssl.principal.mapping.rules";

	private TokenPolicyCache cache = new TokenPolicyCache(System::currentTimeMillis, TokenPolicy.Defaults.DEFAULT);
	private DefaultKafkaPrincipalBuilder defaultBuilder = new DefaultKafkaPrincipalBuilder(null, null);

	@Override
	public void configure(Map<String, ?> configs) {
		cache = new TokenPolicyCache(System::currentTimeMillis, TokenPolicy.Defaults.from(configs));
		Object sslRules = configs.get(SSL_PRINCIPAL_MAPPING_RULES_CONFIG);
		defaultBuilder = new DefaultKafkaPrincipalBuilder(null, SslPrincipalMapper.fromRules(null == sslRules ? "DEFAULT" : sslRules.toString()));
	}

	@Override
	public KafkaPrincipal build(AuthenticationContext context) {
		if (context instanceof SaslAuthenticationContext sasl) {
			SaslServer server = sasl.server();
			if (MECHANISM.equals(server.getMechanismName()) && server.getNegotiatedProperty(TOKEN_PROPERTY) instanceof OAuthBearerToken token) {
				return new OAuthBearerClaimsPrincipal(server.getAuthorizationID(), cache.get(token));
			}
		}
		return defaultBuilder.build(context);
	}

	// KRaft forwards some requests to the controller with the principal; the policy is not needed there.
	@Override
	public byte[] serialize(KafkaPrincipal principal) throws SerializationException {
		return defaultBuilder.serialize(principal);
	}

	@Override
	public KafkaPrincipal deserialize(byte[] bytes) throws SerializationException {
		return defaultBuilder.deserialize(bytes);
	}

	int cachedTokens() {
		return cache.size();
	}
}
