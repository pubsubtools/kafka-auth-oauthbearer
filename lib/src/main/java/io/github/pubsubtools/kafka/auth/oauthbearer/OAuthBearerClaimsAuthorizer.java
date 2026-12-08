package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.kafka.common.acl.AclOperation;
import org.apache.kafka.common.protocol.ApiKeys;
import org.apache.kafka.common.resource.ResourcePattern;
import org.apache.kafka.common.resource.ResourceType;
import org.apache.kafka.metadata.authorizer.StandardAuthorizer;
import org.apache.kafka.server.authorizer.Action;
import org.apache.kafka.server.authorizer.AuthorizableRequestContext;
import org.apache.kafka.server.authorizer.AuthorizationResult;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * authorizer.class.name: for principals whose token has a {@value TokenPolicy#CLAIM} claim, the policy decides every
 * action (see {@link TokenPolicy}). Tokens without the claim are decided by {@value #MISSING_CONFIG}: acl (default), allow
 * or deny. Other mechanisms are decided by the KRaft ACL authorizer, with the standard super.users and
 * allow.everyone.if.no.acl.found.
 *
 * <p>The rules see {"kafka": {...}, "token": {claims}}, where kafka has: operation, resource_type, resource_name,
 * pattern_type, topic_name (null unless resource_type is TOPIC), by_resource_type, listener, security_protocol,
 * client_id, client_address, principal, request, request_version.
 */
public class OAuthBearerClaimsAuthorizer extends StandardAuthorizer {
	// Decisions: denied at INFO, allowed at DEBUG. The plugin's own logger, so its level is set apart from the ACL audit log.
	private static final Logger audit = LoggerFactory.getLogger(OAuthBearerClaimsAuthorizer.class);

	/** What decides for an OAUTHBEARER token without a kafka-policy claim. */
	public enum Missing { ACL, ALLOW, DENY }

	public static final String MISSING_CONFIG = "oauthbearer.policy.missing";

	private Missing missing = Missing.ACL;

	@Override
	public void configure(Map<String, ?> configs) {
		super.configure(configs);
		missing = Configs.enumValue(configs, MISSING_CONFIG, Missing.class, Missing.ACL);
	}

	@Override
	public List<AuthorizationResult> authorize(AuthorizableRequestContext context, List<Action> actions) {
		logNewSource(context);
		TokenPolicy policy = policyOf(context);
		if (null == policy) {
			AuthorizationResult result = missingResult(context);
			if (null == result) {
				return super.authorize(context, actions);
			}
			// Allowed requests of tokens without a policy aren't logged: that is every request of every such client. The
			// cache logs each new token instead.
			for (Action action : actions) {
				if (AuthorizationResult.DENIED == result && action.logIfDenied()) {
					log(context, action.operation(), action.resourcePattern().toString(), missingDecision(), true);
				}
			}
			return actions.stream().map(a -> result).toList();
		}
		List<AuthorizationResult> results = new ArrayList<>(actions.size());
		for (Action action : actions) {
			ResourcePattern resource = action.resourcePattern();
			TokenPolicy.Decision decision = policy.decide(facts(context, action.operation(), resource.resourceType(),
				resource.name(), resource.patternType().name(), false));
			results.add(decision.allowed() ? AuthorizationResult.ALLOWED : AuthorizationResult.DENIED);
			log(context, action.operation(), resource.toString(), decision, decision.allowed() ? action.logIfAllowed() : action.logIfDenied());
		}
		return results;
	}

	/**
	 * Asked without a resource name, e.g. whether an idempotent producer may WRITE to any topic (InitProducerId).
	 * The rules see resource_name and topic_name null and by_resource_type true. If no rule allows that, TOPIC WRITE is
	 * still allowed when the policy has allow rules and no deny rule matched: each write is checked per topic anyway.
	 */
	@Override
	public AuthorizationResult authorizeByResourceType(AuthorizableRequestContext context, AclOperation op, ResourceType resourceType) {
		logNewSource(context);
		TokenPolicy policy = policyOf(context);
		if (null == policy) {
			AuthorizationResult result = missingResult(context);
			return null == result ? super.authorizeByResourceType(context, op, resourceType) : result;
		}
		TokenPolicy.Decision decision = policy.decide(facts(context, op, resourceType, null, "ANY", true));
		if (!decision.allowed() && null == decision.ruleId() && ResourceType.TOPIC == resourceType && AclOperation.WRITE == op && policy.hasAllowRules()) {
			decision = new TokenPolicy.Decision(true, null, "allowed: has allow rules, writes are checked per topic");
		}
		log(context, op, resourceType + ":*", decision, true);
		return decision.allowed() ? AuthorizationResult.ALLOWED : AuthorizationResult.DENIED;
	}

	static Map<String, Object> facts(AuthorizableRequestContext context, AclOperation op, ResourceType resourceType,
			String resourceName, String patternType, boolean byResourceType) {
		Map<String, Object> kafka = new HashMap<>();
		kafka.put("operation", op.name());
		kafka.put("resource_type", resourceType.name());
		kafka.put("resource_name", resourceName);
		kafka.put("pattern_type", patternType);
		kafka.put("topic_name", ResourceType.TOPIC == resourceType ? resourceName : null);
		kafka.put("by_resource_type", byResourceType);
		kafka.put("listener", context.listenerName());
		kafka.put("security_protocol", null == context.securityProtocol() ? null : context.securityProtocol().name());
		kafka.put("client_id", context.clientId());
		kafka.put("client_address", null == context.clientAddress() ? null : context.clientAddress().getHostAddress());
		kafka.put("principal", context.principal().toString());
		kafka.put("request", requestName(context.requestType()));
		kafka.put("request_version", context.requestVersion());
		return kafka;
	}

	private static String requestName(int requestType) {
		try {
			return ApiKeys.forId(requestType).name();
		} catch (IllegalArgumentException e) {
			return Integer.toString(requestType);
		}
	}

	/** The configured result for an OAUTHBEARER token without a policy; null if ACLs decide. */
	private AuthorizationResult missingResult(AuthorizableRequestContext context) {
		if (Missing.ACL == missing || !(context.principal() instanceof OAuthBearerClaimsPrincipal)) {
			return null;
		}
		return Missing.ALLOW == missing ? AuthorizationResult.ALLOWED : AuthorizationResult.DENIED;
	}

	private TokenPolicy.Decision missingDecision() {
		return new TokenPolicy.Decision(Missing.ALLOW == missing, null, "no kafka-policy claim, " + MISSING_CONFIG + "=" + missing.name().toLowerCase(java.util.Locale.ROOT));
	}

	/**
	 * Logs each token once per source (client address, client id, listener) at INFO, with its id, so one token used from
	 * several places can be told apart, and followed across brokers.
	 */
	private static void logNewSource(AuthorizableRequestContext context) {
		if (!(context.principal() instanceof OAuthBearerClaimsPrincipal principal) || !audit.isInfoEnabled()) {
			return;
		}
		String address = null == context.clientAddress() ? null : context.clientAddress().getHostAddress();
		TokenPolicy policy = principal.policy();
		if (policy.newSource(address + "|" + context.clientId() + "|" + context.listenerName())) {
			audit.info("Token {} of {} used from host = {}, client_id = {}, listener = {}; expires {}: {}", policy.tokenId(),
				principal, address, context.clientId(), context.listenerName(), Instant.ofEpochMilli(policy.expiresAtMs()), policy);
		}
	}

	private static TokenPolicy policyOf(AuthorizableRequestContext context) {
		if (context.principal() instanceof OAuthBearerClaimsPrincipal principal && principal.policy().present()) {
			return principal.policy();
		}
		return null;
	}

	private static void log(AuthorizableRequestContext context, AclOperation op, String resource, TokenPolicy.Decision decision, boolean wanted) {
		if (!wanted || !(decision.allowed() ? audit.isDebugEnabled() : audit.isInfoEnabled())) {
			return;
		}
		String message = "Principal = {} is {} operation = {} from host = {} on resource = {} by kafka-policy: {}";
		Object[] args = {context.principal(), decision.allowed() ? "Allowed" : "Denied", op,
			null == context.clientAddress() ? null : context.clientAddress().getHostAddress(), resource, decision.reason()};
		if (decision.allowed()) {
			audit.debug(message, args);
		} else {
			audit.info(message, args);
		}
	}
}
