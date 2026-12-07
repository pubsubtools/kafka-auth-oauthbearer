package io.github.pubsubtools.kafka.auth.oauthbearer;

import static io.github.pubsubtools.kafka.auth.oauthbearer.Tokens.token;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.concurrent.atomic.AtomicLong;

import org.apache.kafka.common.security.oauthbearer.OAuthBearerToken;
import org.junit.jupiter.api.Test;

class TokenPolicyCacheTest {
	private final AtomicLong now = new AtomicLong(1_000_000);
	private final TokenPolicyCache cache = new TokenPolicyCache(now::get, TokenPolicy.Defaults.DEFAULT);

	static String allowTopic(String topic) {
		return "{\"kafka-policy\":[{\"rule\":\"kafka.topic_name == '" + topic + "'\"}]}";
	}

	@Test
	void sameTokenIsCompiledOnce() {
		OAuthBearerToken token = token("alice", allowTopic("a"), now.get() + 60_000);
		assertSame(cache.get(token), cache.get(token));
		// Another connection presenting the same token shares the entry.
		assertSame(cache.get(token), cache.get(token("alice", allowTopic("a"), now.get() + 60_000)));
		assertEquals(1, cache.size());
	}

	@Test
	void newTokenAfterReauthenticationGetsItsOwnPolicy() {
		TokenPolicy before = cache.get(token("alice", allowTopic("a"), now.get() + 60_000));
		TokenPolicy after = cache.get(token("alice", allowTopic("b"), now.get() + 120_000));
		assertNotSame(before, after);
		assertTrue(before.decide(TokenPolicyTest.topic("WRITE", "a")).allowed());
		assertFalse(after.decide(TokenPolicyTest.topic("WRITE", "a")).allowed());
		assertTrue(after.decide(TokenPolicyTest.topic("WRITE", "b")).allowed());
	}

	@Test
	void expiredTokensArePurged() {
		cache.get(token("alice", allowTopic("a"), now.get() + 10_000));
		cache.get(token("bob", allowTopic("b"), now.get() + 10 * TokenPolicyCache.PURGE_INTERVAL_MS));
		assertEquals(2, cache.size());

		now.addAndGet(TokenPolicyCache.PURGE_INTERVAL_MS);
		cache.get(token("bob", allowTopic("b"), 0));
		assertEquals(1, cache.size(), "alice's expired token is gone, bob's is kept");
	}
}
