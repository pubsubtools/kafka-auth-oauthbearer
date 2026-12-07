package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;

import io.burt.jmespath.Adapter;
import io.burt.jmespath.Expression;
import io.burt.jmespath.JmesPathType;
import io.burt.jmespath.RuntimeConfiguration;
import io.burt.jmespath.function.ArgumentConstraints;
import io.burt.jmespath.function.BaseFunction;
import io.burt.jmespath.function.FunctionArgument;
import io.burt.jmespath.function.FunctionRegistry;
import io.burt.jmespath.jackson.JacksonRuntime;

/** JMESPath rules: the rule matches if the expression's result is truthy. Adds matches(string, regex). */
final class JmesPathRuleEngine implements RuleEngine {
	static final String NAME = "jmespath";

	private final JacksonRuntime runtime = new JacksonRuntime(RuntimeConfiguration.builder()
		.withFunctionRegistry(FunctionRegistry.defaultRegistry().extend(new MatchesFunction()))
		.build(), PolicyInput.MAPPER);

	@Override
	public CompiledRule compile(String expression) {
		Expression<JsonNode> compiled = runtime.compile(expression);
		return input -> runtime.isTruthy(compiled.search(input.json()));
	}

	/** matches(string, regex): true if the regex is found in the string, like CEL's matches(). Anchor it with ^...$ for a full match. */
	static final class MatchesFunction extends BaseFunction {
		private static final int MAX_PATTERNS = 1024;
		private static final Map<String, Pattern> patterns = new ConcurrentHashMap<>();

		MatchesFunction() {
			super("matches", ArgumentConstraints.typeOf(JmesPathType.STRING), ArgumentConstraints.typeOf(JmesPathType.STRING));
		}

		@Override
		protected <T> T callFunction(Adapter<T> runtime, List<FunctionArgument<T>> arguments) {
			String value = runtime.toString(arguments.get(0).value());
			String regex = runtime.toString(arguments.get(1).value());
			Pattern pattern = patterns.get(regex);
			if (null == pattern) {
				pattern = Pattern.compile(regex);
				if (patterns.size() < MAX_PATTERNS) {
					patterns.put(regex, pattern);
				}
			}
			return runtime.createBoolean(pattern.matcher(value).find());
		}
	}
}
