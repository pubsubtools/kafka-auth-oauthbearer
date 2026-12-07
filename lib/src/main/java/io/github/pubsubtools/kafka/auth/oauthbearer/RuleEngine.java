package io.github.pubsubtools.kafka.auth.oauthbearer;

/** Compiles a policy rule's expression once per token; the result is evaluated per authorization. */
interface RuleEngine {
	/** @throws Exception if the expression does not compile */
	CompiledRule compile(String expression) throws Exception;

	interface CompiledRule {
		/** Whether the rule matches the document {"kafka": ..., "token": ...}. */
		boolean matches(PolicyInput input) throws Exception;
	}
}
