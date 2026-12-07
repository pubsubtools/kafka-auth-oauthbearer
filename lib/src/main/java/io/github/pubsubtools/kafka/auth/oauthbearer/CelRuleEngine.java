package io.github.pubsubtools.kafka.auth.oauthbearer;

import org.projectnessie.cel.checker.Decls;
import org.projectnessie.cel.tools.Script;
import org.projectnessie.cel.tools.ScriptHost;

/** CEL rules: variables kafka and token are maps; the rule matches if the expression returns true. */
final class CelRuleEngine implements RuleEngine {
	static final String NAME = "cel";

	private final ScriptHost host = ScriptHost.newBuilder().build();

	@Override
	public CompiledRule compile(String expression) throws Exception {
		Script script = host.buildScript(expression)
			.withDeclarations(
				Decls.newVar("kafka", Decls.newMapType(Decls.String, Decls.Dyn)),
				Decls.newVar("token", Decls.newMapType(Decls.String, Decls.Dyn)))
			.build();
		return input -> Boolean.TRUE.equals(script.execute(Object.class, input.variables()));
	}
}
