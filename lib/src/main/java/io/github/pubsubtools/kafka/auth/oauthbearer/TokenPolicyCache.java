package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.LongSupplier;

import org.apache.kafka.common.security.oauthbearer.OAuthBearerToken;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Compiled policies by token. The broker builds the principal on every request, so this keeps the JWT from being
 * decoded and its rules compiled each time. Re-authenticating with a new token is a miss, so its policy applies from
 * then on; entries of expired tokens are purged at most once a minute.
 *
 * <p>The broker creates a principal builder for every SASL authentication (each connection and re-authentication), so
 * builders share one cache per {@link TokenPolicy.Defaults}: see {@link #shared}.
 */
final class TokenPolicyCache {
	private static final Logger log = LoggerFactory.getLogger(TokenPolicyCache.class);
	static final long PURGE_INTERVAL_MS = 60_000;
	private static final ConcurrentMap<TokenPolicy.Defaults, TokenPolicyCache> SHARED = new ConcurrentHashMap<>();

	/** The broker-wide cache for these defaults. */
	static TokenPolicyCache shared(TokenPolicy.Defaults defaults) {
		return SHARED.computeIfAbsent(defaults, d -> new TokenPolicyCache(System::currentTimeMillis, d));
	}

	private final ConcurrentMap<String, TokenPolicy> byToken = new ConcurrentHashMap<>();
	private final LongSupplier clock;
	private final TokenPolicy.Defaults defaults;
	private volatile long nextPurgeMs;

	TokenPolicyCache(LongSupplier clock, TokenPolicy.Defaults defaults) {
		this.clock = clock;
		this.defaults = defaults;
		this.nextPurgeMs = clock.getAsLong() + PURGE_INTERVAL_MS;
	}

	TokenPolicy get(OAuthBearerToken token) {
		long now = clock.getAsLong();
		if (now >= nextPurgeMs) {
			nextPurgeMs = now + PURGE_INTERVAL_MS;
			int before = byToken.size();
			byToken.values().removeIf(p -> p.expiresAtMs() <= now);
			int purged = before - byToken.size();
			if (purged > 0) {
				log.info("Purged {} expired tokens, {} cached", purged, byToken.size());
			}
		}
		return byToken.computeIfAbsent(token.value(), jwt -> {
			TokenPolicy policy = TokenPolicy.parse(jwt, token.lifetimeMs(), defaults);
			log.debug("New token {} for {}, expires {}: {}", policy.tokenId(), token.principalName(), Instant.ofEpochMilli(token.lifetimeMs()), policy);
			return policy;
		});
	}

	int size() {
		return byToken.size();
	}
}
