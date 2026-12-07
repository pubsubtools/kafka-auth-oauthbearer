package io.github.pubsubtools.kafka.auth.oauthbearer;

import org.apache.kafka.common.security.auth.KafkaPrincipal;

/**
 * A User principal authenticated with OAUTHBEARER, carrying its token's compiled kafka-policy.
 * Equality stays type + name, so re-authenticating with a refreshed token keeps the same principal.
 */
public class OAuthBearerClaimsPrincipal extends KafkaPrincipal {
	private final TokenPolicy policy;

	public OAuthBearerClaimsPrincipal(String name, TokenPolicy policy) {
		super(USER_TYPE, name);
		this.policy = policy;
	}

	public TokenPolicy policy() {
		return policy;
	}
}
