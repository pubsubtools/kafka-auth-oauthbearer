# kafka-auth-oauthbearer

Authorizes Kafka requests from a policy carried in the client's OAUTHBEARER token: the `kafka-policy` claim holds rules, in JMESPath or CEL, evaluated against the request and the token's claims.
The broker needs no policy configuration. One jar works with Kafka 3.x (KRaft, tested on 3.7.2) and 4.x (tested on 4.4.0).

## The policy

```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "no-internal", "effect": "deny", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && kafka.topic_name.startsWith('_')" },
    { "id": "own-topics",
      "rule": "contains(['orders', 'payments'], kafka.topic_name)" }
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

- JMESPath ([io.burt/jmespath-java](https://github.com/burtcorp/jmespath-java)), plus `matches(string, regex)`. Quote keys with dashes: `token."kafka-prefix"`. A list literal: `['orders', 'payments']`.
- CEL ([projectnessie/cel-java](https://github.com/projectnessie/cel-java)): `kafka` and `token` are maps, e.g. `kafka.topic_name in ['orders', 'payments']`, `token['kafka-prefix']`.

Both engines' regex functions find the pattern anywhere in the string; anchor it with `^...$` for a full match.

## Examples

Each example is a complete token payload, written once with each engine. `ReadmeExamplesTest` reads them from this file and checks each one in both engines.

Kafka checks more than topics. A producer also needs `DESCRIBE` on its topics for metadata. A consumer needs `READ` on its group, and `DESCRIBE` on it to fetch offsets. A transactional producer needs its transactional ID. The idempotent producer's "may it WRITE any topic?" check passes on its own when the policy has allow rules (see [What the rules see](#what-the-rules-see)).

Deny rules that read `topic_name` start with `kafka.resource_type == 'TOPIC' && !kafka.by_resource_type`. Otherwise `topic_name` is `null`, the rule fails to evaluate, and a deny rule that fails denies.

### 1. Producer to listed topics

<!-- example: producer jmespath -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "write-topics",
      "rule": "kafka.resource_type == 'TOPIC' && contains(['WRITE', 'DESCRIBE'], kafka.operation) && contains(['orders', 'payments'], kafka.topic_name)" }
  ]
}
```

<!-- example: producer cel -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "write-topics", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && kafka.operation in ['WRITE', 'DESCRIBE'] && kafka.topic_name in ['orders', 'payments']" }
  ]
}
```

- **Allowed:** writing to and describing `orders` and `payments`.
- **Denied:** any other topic (`audit`), and reading from `orders`. Nothing matches, so the default denies it.

### 2. Consumer of listed topics, with its own group

<!-- example: consumer jmespath -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "read-topics",
      "rule": "kafka.resource_type == 'TOPIC' && contains(['READ', 'DESCRIBE'], kafka.operation) && contains(['orders', 'payments'], kafka.topic_name)" },
    { "id": "own-group",
      "rule": "kafka.resource_type == 'GROUP' && kafka.resource_name == 'orders-consumer' && contains(['READ', 'DESCRIBE'], kafka.operation)" }
  ]
}
```

<!-- example: consumer cel -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "read-topics", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && kafka.operation in ['READ', 'DESCRIBE'] && kafka.topic_name in ['orders', 'payments']" },
    { "id": "own-group", "engine": "cel",
      "rule": "kafka.resource_type == 'GROUP' && kafka.resource_name == 'orders-consumer' && kafka.operation in ['READ', 'DESCRIBE']" }
  ]
}
```

- **Allowed:** reading `orders` and `payments` in the group `orders-consumer`.
- **Denied:** other groups, and writing to the topics.

### 3. client_id and topic name prefixes from a claim

The client's `client.id` must start with `<prefix>-`, and its topics with `<prefix>.`, where the prefix is the token's `kafka-prefix` claim. Everything else (groups, transactional IDs, metadata) is allowed.

<!-- example: prefixes jmespath -->
```json
{
  "kafka-prefix": "orders",
  "kafka-policy": [
    { "id": "client-id-prefix", "effect": "deny",
      "rule": "!starts_with(kafka.client_id, join('', [token.\"kafka-prefix\", '-']))" },
    { "id": "topic-prefix", "effect": "deny",
      "rule": "kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && !starts_with(kafka.topic_name, join('', [token.\"kafka-prefix\", '.']))" },
    { "id": "everything-else", "rule": "`true`" }
  ]
}
```

<!-- example: prefixes cel -->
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

- **Allowed:** client `orders-producer-1` writing to `orders.events`.
- **Denied:** the same client writing to `payments.events`, by `topic-prefix`.
- **Denied:** clients `payments-app` and `ordersx-app` doing anything, by `client-id-prefix`.
- **Denied:** a client that sends no `client.id`. The first rule fails to evaluate, and a deny rule that fails denies.

The rules are deny rules, so they apply to every request whatever the allow rules say. Deny rules are checked first, so `everything-else` only allows what both let through.

### 4. A team's topics and groups, by regex

The token's `team` claim names the team. Its topics are `team-<team>.<name>`, with `<name>` in lowercase letters, digits and dashes, and its groups start with `team-<team>-`.

<!-- example: team jmespath -->
```json
{
  "team": "blue",
  "kafka-policy": [
    { "id": "team-topics",
      "rule": "kafka.resource_type == 'TOPIC' && matches(kafka.topic_name, join('', ['^team-', token.team, '[.][a-z0-9-]+$']))" },
    { "id": "team-groups",
      "rule": "kafka.resource_type == 'GROUP' && starts_with(kafka.resource_name, join('', ['team-', token.team, '-']))" }
  ]
}
```

<!-- example: team cel -->
```json
{
  "team": "blue",
  "kafka-policy": [
    { "id": "team-topics", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && kafka.topic_name.matches('^team-' + token.team + '[.][a-z0-9-]+$')" },
    { "id": "team-groups", "engine": "cel",
      "rule": "kafka.resource_type == 'GROUP' && kafka.resource_name.startsWith('team-' + token.team + '-')" }
  ]
}
```

- **Allowed:** `team-blue.events`, `team-blue.clicks-v2` and the group `team-blue-app`.
- **Denied:** `team-red.events`, `team-blue.Events` (uppercase), `team-blue` (no name) and the group `team-red-app`.

`[.]` matches a literal dot without needing a backslash, which would have to be escaped in the JSON.

### 5. Writes need an OAuth scope

Reads of `orders.*` topics are allowed, but writes need the `strmproc-kafka/write` scope in the token's space-separated `scope` claim. Everything that isn't a topic is allowed.

<!-- example: scope jmespath -->
```json
{
  "scope": "strmproc-kafka/broker strmproc-kafka/write",
  "kafka-policy": [
    { "id": "write-needs-scope", "effect": "deny",
      "rule": "kafka.operation == 'WRITE' && !matches(token.scope, '(^| )strmproc-kafka/write( |$)')" },
    { "id": "orders-topics",
      "rule": "kafka.resource_type != 'TOPIC' || starts_with(kafka.topic_name, 'orders.')" }
  ]
}
```

<!-- example: scope cel -->
```json
{
  "scope": "strmproc-kafka/broker strmproc-kafka/write",
  "kafka-policy": [
    { "id": "write-needs-scope", "effect": "deny", "engine": "cel",
      "rule": "kafka.operation == 'WRITE' && !token.scope.matches('(^| )strmproc-kafka/write( |$)')" },
    { "id": "orders-topics", "engine": "cel",
      "rule": "kafka.resource_type != 'TOPIC' || kafka.topic_name.startsWith('orders.')" }
  ]
}
```

- **With the scope:** writing to and reading `orders.events` is allowed, and `payments.events` is denied.
- **Without the scope:** reading `orders.events` is allowed, and writing is denied by `write-needs-scope`.
- **No `scope` claim at all:** writes are denied, because the deny rule fails to evaluate.

The regex matches the whole scope, so `strmproc-kafka/write-all` doesn't count.

### 6. Writes only from the private network

Writes must come through the `PRIVATE` listener from a `10.` address. Everything else is allowed.

<!-- example: network jmespath -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "write-from-private", "effect": "deny",
      "rule": "kafka.operation == 'WRITE' && !(kafka.listener == 'PRIVATE' && starts_with(kafka.client_address, '10.'))" },
    { "id": "everything-else", "rule": "`true`" }
  ]
}
```

<!-- example: network cel -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "write-from-private", "effect": "deny", "engine": "cel",
      "rule": "kafka.operation == 'WRITE' && !(kafka.listener == 'PRIVATE' && kafka.client_address.startsWith('10.'))" },
    { "id": "everything-else", "rule": "`true`" }
  ]
}
```

- **Allowed:** writes on `PRIVATE` from `10.1.2.3`, and reads from anywhere.
- **Denied:** writes on `PUBLIC`, even from `10.1.2.3`, and writes on `PRIVATE` from `192.168.1.5`.

`client_address` is the address the broker sees. Behind a proxy or load balancer, that's the proxy's address.

### 7. Transactional producer

A consume-transform-produce app writes `orders.*` topics in transactions, with transactional IDs `orders-tx-*`. It commits its offsets in the transaction with its group, `orders-processor`.

<!-- example: transactional jmespath -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "topics",
      "rule": "kafka.resource_type == 'TOPIC' && contains(['WRITE', 'DESCRIBE'], kafka.operation) && starts_with(kafka.topic_name, 'orders.')" },
    { "id": "transactional-ids",
      "rule": "kafka.resource_type == 'TRANSACTIONAL_ID' && contains(['WRITE', 'DESCRIBE'], kafka.operation) && starts_with(kafka.resource_name, 'orders-tx-')" },
    { "id": "group",
      "rule": "kafka.resource_type == 'GROUP' && kafka.resource_name == 'orders-processor' && contains(['READ', 'DESCRIBE'], kafka.operation)" }
  ]
}
```

<!-- example: transactional cel -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "topics", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && kafka.operation in ['WRITE', 'DESCRIBE'] && kafka.topic_name.startsWith('orders.')" },
    { "id": "transactional-ids", "engine": "cel",
      "rule": "kafka.resource_type == 'TRANSACTIONAL_ID' && kafka.operation in ['WRITE', 'DESCRIBE'] && kafka.resource_name.startsWith('orders-tx-')" },
    { "id": "group", "engine": "cel",
      "rule": "kafka.resource_type == 'GROUP' && kafka.resource_name == 'orders-processor' && kafka.operation in ['READ', 'DESCRIBE']" }
  ]
}
```

- **Allowed:** transactional ID `orders-tx-1`, writing `orders.events` and the group `orders-processor`.
- **Denied:** transactional ID `payments-tx-1`, and reading `orders.events`. To also consume, add `READ` to the topics.

### 8. Layered: a prefix with exceptions

All `orders.*` topics and `orders-*` groups, except that internal topics (`_...`) are denied, and `orders.audit` is read-only.

<!-- example: layered jmespath -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "no-internal", "effect": "deny",
      "rule": "kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && starts_with(kafka.topic_name, '_')" },
    { "id": "audit-read-only", "effect": "deny",
      "rule": "kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && kafka.topic_name == 'orders.audit' && !contains(['READ', 'DESCRIBE'], kafka.operation)" },
    { "id": "orders-topics",
      "rule": "kafka.resource_type == 'TOPIC' && starts_with(kafka.topic_name, 'orders.')" },
    { "id": "orders-groups",
      "rule": "kafka.resource_type == 'GROUP' && starts_with(kafka.resource_name, 'orders-')" }
  ]
}
```

<!-- example: layered cel -->
```json
{
  "sub": "orders-service",
  "kafka-policy": [
    { "id": "no-internal", "effect": "deny", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && kafka.topic_name.startsWith('_')" },
    { "id": "audit-read-only", "effect": "deny", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && !kafka.by_resource_type && kafka.topic_name == 'orders.audit' && !(kafka.operation in ['READ', 'DESCRIBE'])" },
    { "id": "orders-topics", "engine": "cel",
      "rule": "kafka.resource_type == 'TOPIC' && kafka.topic_name.startsWith('orders.')" },
    { "id": "orders-groups", "engine": "cel",
      "rule": "kafka.resource_type == 'GROUP' && kafka.resource_name.startsWith('orders-')" }
  ]
}
```

- **Allowed:** writing `orders.events`, reading `orders.audit` and the group `orders-app`.
- **Denied:** writing `orders.audit` (by `audit-read-only`), reading `__consumer_offsets` (by `no-internal`), and the group `payments-app`.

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
