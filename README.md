# kafka-auth-oauthbearer

Authorizes Kafka requests from a policy carried in the client's OAUTHBEARER token: the `kafka-policy` claim holds rules, in JMESPath or CEL, evaluated against the request and the token's claims.
The broker needs no policy configuration. One jar works with Kafka 3.x (KRaft, tested on 3.7.2) and 4.x (tested on 4.4.0).

## The policy

```json
{
  "sub": "orders-service",
  "kafka-allowed-topics": ["orders", "payments"],
  "kafka-policy": [
    { "id": "no-internal", "effect": "deny", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && kafka.topic_name.startsWith('_')" },
    { "id": "rule1",
      "rule": "contains(token.\"kafka-allowed-topics\", kafka.topic_name)" }
  ]
}
```

Each rule has:

| Field | Default | |
|---|---|---|
| `rule` | | The expression. |
| `engine` | `jmespath` | `jmespath` (matches if the result is truthy) or `cel` (matches if it returns `true`). |
| `effect` | `allow` | `allow` or `deny`. The default is `oauthbearer.policy.rule.effect`. |
| `id` | `rule<index>` | Shown in the authorizer log. |

Deny rules are evaluated first, and any match denies; then allow rules, and any match allows; otherwise the action is denied (by default: see `oauthbearer.policy.no.match`).
The claim may also be a string holding that JSON array, for IdPs that only issue string claims.

It fails closed:
- A policy with an invalid rule (unknown engine or effect, missing or uncompilable expression) denies everything.
- A deny rule that fails to evaluate denies; an allow rule that fails to evaluate does not allow.
  So guard deny rules that use a field that can be null, e.g. `kafka.resource_type == 'TOPIC' && kafka.topic_name.startsWith('_')`.

Tokens without a `kafka-policy` claim are decided as `oauthbearer.policy.missing` says (ACLs by default); other authentication mechanisms always by the standard ACLs.

### What the rules see

```json
{
  "kafka": {
    "operation": "WRITE",             "resource_type": "TOPIC",
    "resource_name": "orders",        "topic_name": "orders",
    "pattern_type": "LITERAL",        "by_resource_type": false,
    "request": "PRODUCE",             "request_version": 9,
    "listener": "PUBLIC",             "security_protocol": "SASL_PLAINTEXT",
    "client_id": "orders-producer",   "client_address": "10.0.0.12",
    "principal": "User:orders-service"
  },
  "token": { "all": "the token's claims" }
}
```

- `topic_name` is `null` unless `resource_type` is `TOPIC`.
- `by_resource_type` is `true` when Kafka asks whether the client may do an operation on any resource of a type, with `resource_name` and `topic_name` `null`.
  The idempotent producer check (may it WRITE any topic?) is also allowed when no rule allows it but the policy has allow rules and no deny rule matched: each write is still checked per topic.
- The policy decides every action, not only topics: a consumer's policy must allow its group, a transactional producer's its transactional id.

### Engines

- JMESPath ([io.burt/jmespath-java](https://github.com/burtcorp/jmespath-java)), plus `matches(string, regex)`. Quote keys with dashes: `token."kafka-allowed-topics"`.
- CEL ([projectnessie/cel-java](https://github.com/projectnessie/cel-java)): `kafka` and `token` are maps, e.g. `kafka.topic_name in token['kafka-allowed-topics']`.

Both engines' regex functions find the pattern anywhere in the string; anchor it with `^...$` for a full match.

### Example: client_id and topic name prefixes

The client's `client.id` must start with `<prefix>-`, and the topics it uses must start with `<prefix>.`, where the prefix comes from the token's `kafka-prefix` claim. Everything else (groups, transactional IDs, metadata) is allowed:

```json
{
  "kafka-prefix": "orders",
  "kafka-policy": [
    { "id": "client-id-prefix", "effect": "deny", "engine": "cel",
      "rule": "!kafka.client_id.startsWith(token['kafka-prefix'] + '-')" },
    { "id": "topic-prefix", "effect": "deny", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && !kafka.topic_name.startsWith(token['kafka-prefix'] + '.')" },
    { "id": "everything-else", "rule": "`true`" }
  ]
}
```

With `kafka-prefix: orders`:
- **Allowed:** client `orders-producer-1` writing to `orders.events`.
- **Denied:** client `orders-producer-1` writing to `payments.events`, by `topic-prefix`.
- **Denied:** client `payments-app` doing anything at all, by `client-id-prefix`.

How the rules behave:
- They're deny rules, so they apply to every request whatever the allow rules say.
- `!kafka.by_resource_type` lets through the idempotent producer's "may it WRITE any topic?" check, where `topic_name` is `null`. Each write is still checked against its own topic.
- If a client sends no `client.id` (`null`), the first rule fails to evaluate. A deny rule that fails denies, so the client is denied.
- Deny rules are checked first, so `everything-else` only allows what both deny rules let through.

The same rules in JMESPath:

```json
{ "id": "client-id-prefix", "effect": "deny",
  "rule": "!starts_with(kafka.client_id, join('', [token.\"kafka-prefix\", '-']))" },
{ "id": "topic-prefix", "effect": "deny",
  "rule": "kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && !starts_with(kafka.topic_name, join('', [token.\"kafka-prefix\", '.']))" }
```

To restrict consumer groups the same way, add a deny rule on `kafka.resource_type == 'GROUP'` and `kafka.resource_name`.

## How it works

- `OAuthBearerClaimsPrincipalBuilder` (`principal.builder.class`) puts the token's compiled policy on the principal of OAUTHBEARER sessions.
  The broker builds the principal on every request, so policies are cached by token, and each one memoizes its decisions per distinct request.
  A client that re-authenticates with a new token gets the new token's policy from then on.
- `OAuthBearerClaimsAuthorizer` (`authorizer.class.name`) extends the KRaft `StandardAuthorizer`: the policy decides for principals that have one, ACLs for everyone else.

Policies are fixed for the life of an authenticated session, so set `connections.max.reauth.ms`: the broker then makes clients re-authenticate when their token expires or that time passes, whichever is sooner.
Without it (the default 0), a connection keeps its first token's policy for as long as it stays open.

## Broker configuration

```properties
principal.builder.class=io.github.pubsubtools.kafka.auth.oauthbearer.OAuthBearerClaimsPrincipalBuilder
authorizer.class.name=io.github.pubsubtools.kafka.auth.oauthbearer.OAuthBearerClaimsAuthorizer
connections.max.reauth.ms=300000
# Brokers and controllers must be super users. Without a policy, ACLs decide:
super.users=User:ANONYMOUS
allow.everyone.if.no.acl.found=true
```

Optional defaults (values are case-insensitive; an unknown value stops the broker at startup):

| Property | Values | Default | |
|---|---|---|---|
| `oauthbearer.policy.missing` | `acl`, `allow`, `deny` | `acl` | An OAUTHBEARER token without a `kafka-policy` claim. |
| `oauthbearer.policy.no.match` | `allow`, `deny` | `deny` | No rule matched. With `allow`, deny rules make a blocklist. |
| `oauthbearer.policy.rule.effect` | `allow`, `deny` | `allow` | A rule without `effect`. |

An invalid policy denies everything regardless of these.

Logging, all under `io.github.pubsubtools.kafka.auth.oauthbearer`:
- INFO:
  - Denied actions.
  - Each token, once per source it's used from, and once per broker: `Token <id> of <principal> used from host = <ip>, client_id = <id>, listener = <name>; expires <time>: <policy>`. The token ID is its `jti` claim, or the start of its SHA-256, so one token is easy to follow across sources and brokers. The policy shows rule IDs only, never claims. Up to 256 sources are logged per token. Kafka gives the broker no per-instance client ID, so set a distinct `client.id` per instance to tell instances behind the same address apart.
  - Each sweep of expired tokens from the cache.
- DEBUG: each new token as it's cached, allowed actions of tokens that have a policy, and failing allow rules. Allowed actions of tokens without a policy aren't logged.
- WARN: invalid policies and failing deny rules.

The token cache is one per broker, shared by all connections, keyed by token (not principal: apps sharing a principal have their own tokens), and has no size limit. Entries are removed when their token expires, swept at most once a minute. Each token's decisions are memoized per distinct request, up to 4096; beyond that they're evaluated without being memoized.

Copy `lib/build/libs/kafka-auth-oauthbearer-<version>.jar` and `lib/dependencies/*` (`./gradlew jar copyDependencies`) to the broker's `libs/`.
Kafka, Jackson and slf4j come from the broker; `cel-standalone` relocates its own dependencies, so it cannot clash with the broker's protobuf.

## Build and test

```sh
./gradlew test -PkafkaVersion=4.4.0              # unit tests, against Kafka 3.7.2 by default
./gradlew integrationTest -PkafkaVersion=4.4.0   # apache/kafka:<version> in Docker, with unsigned test tokens
./gradlew integrationTest -PkafkaImage=apache/kafka:4.4.0   # the jar built against 3.7.2 on a 4.4.0 broker
```

`KAFKA_VERSION` works instead of `-PkafkaVersion`; Kafka artifacts are taken from `mavenLocal()` first, so a fork's build can be used.

## Limitations

- KRaft only (extends `StandardAuthorizer`).
- Kerberos (GSSAPI) principals are not supported by the principal builder.
- Rules run in the broker: a pathological regex costs CPU, though each distinct request is evaluated once per token.
- Decisions are not counted in Kafka 4.x's authorizer metrics.
- Requests the broker forwards to the controller carry only the principal's name, so the controller decides them by ACLs.
