# Threat model

Threats specific to the agent and its directory bridge, the controls in this repository, and the known gaps. Each control names the file that implements it.

## T1. A caller other than the tenant Worker drives the agentd directory bridge

**Severity:** critical · **Status:** partial

The directory bridge runs on a customer host and turns HTTP calls into LDAP operations with the directory service account. Anyone who can reach its loopback port or its tunnel route and is believed could search the directory. A token minted for another purpose with the same tenant key (an access or ID token), a token for another connector, a replayed token, or a token reused with a different method, path or body must all be refused.

### Controls

- Every bridge route requires a compact JWT whose alg is exactly ES256, verified with go-jose against the JWKS of the issuer pinned in the bridge config (never taken from the token). alg none, HMAC and header-supplied keys (jwk, jku, x5u, crit) are refused. (`internal/bridge/reqauth/reqauth.go`)
- Token confusion: typ must be sigilen-bridge+jwt and aud must contain urn:sigilen:connector:<this connector>, so an access token, ID token or a token for another connector signed by the same tenant key is refused. (`internal/bridge/reqauth/reqauth.go`)
- Replay and tampering: lifetime is at most 120 s, the jti is remembered until expiry in a bounded cache that refuses new tokens when full, and the token is bound to the HTTP method, the path (no query string) and the SHA-256 of the body, compared in constant time. (`internal/bridge/reqauth/reqauth.go`)
- The bridge listens on a loopback address only, and starts only when a bridge config is passed to agentd run and names the enrolled connector. (`internal/bridge/config.go`, `cmd/sigilen-agentd/main.go`)
- Forged answers: every response written after the request token verified carries `Sigilen-Bridge-Signature`, an ES256 compact JWS (go-jose) over the request token's jti, the HTTP status and the SHA-256 of the exact body, with a key only the agent holds (`bridge-response.key`, owner-only, rotated with the HPKE key). Another holder of the transport credential, or anything on the tunnel path, can no longer answer in the agent's name or alter an answer (for example turn `invalid_credentials` into `ok`, or change groups) without the Worker noticing, once the Worker verifies it (`testclient.VerifyResponse` is the reference). Responses refused before the token verified (401, 404) are unsigned and carry nothing to trust. (`internal/bridge/server.go`, `internal/bridge/respkey`, `internal/bridge/testclient/respverify.go`)

### Gaps

- The jti replay cache is per agentd process: after a restart, or with two agents on one connector, a captured token can be replayed once within its 120 s lifetime. mTLS between the tenant Worker and the bridge (approved as a second layer) is not built, and the tenant Worker does not mint these tokens yet.
- Response signatures protect only once the Worker refuses an unsigned or unverifiable response; until Sigilen enforces them (in progress against the contract in `internal/bridge/doc.go`), a forged answer is still accepted. The response key is not in a hardware or OS key store (as for the HPKE key, T10).

### Tests

- `internal/bridge/reqauth/reqauth_test.go`
- `internal/bridge/server_test.go`
- `internal/bridge/response_signing_test.go`: every route signed and verified, errors after authentication signed, 401 and 404 unsigned, tampered body, jti, status or signature detected, rotation, signing failure.
- `internal/bridge/respkey/respkey_test.go`: worked vector, permissions, rotation and pruning, concurrent first starts.

## T2. The bridge's JWKS fetch is redirected, flooded or starved

**Severity:** high · **Status:** mitigated

The bridge trusts whatever keys it fetches from the tenant issuer. A redirect to another host, an oversized response, or unauthenticated requests naming unknown key ids that force a fetch each time would let an attacker swap the trust anchor or exhaust the agent. When the keys cannot be refreshed the bridge must deny, not fall back to old or no verification.

### Controls

- The JWKS URL is built from the configured https issuer only; redirects are never followed, the fetch has a timeout, and only public P-256 signing keys are used (other key types in the same set, such as ML-DSA, are skipped). (`internal/bridge/reqauth/reqauth.go`)
- Fetches are rate limited (one per minimum interval, including for unknown key ids), cached with a TTL, and a stale cache that cannot be refreshed denies every request. (`internal/bridge/reqauth/jwks.go`)

### Tests

- `internal/bridge/reqauth/reqauth_test.go`

## T3. The bridge binds or searches the directory over an unprotected or impersonated channel

**Severity:** critical · **Status:** partial

The bridge holds a directory service account and will later carry user passwords. A cleartext LDAP bind, a StartTLS downgrade, or a TLS session with a server that is not the customer's domain controller exposes the service account and directory contents on the customer network. An empty bind password is an unauthenticated bind that many servers accept as anonymous.

### Controls

- There is no cleartext mode: the config accepts ldaps:// or ldap:// with start_tls only, and rejects unknown fields. (`internal/bridge/config.go`)
- TLS 1.2 or later with the customer CA bundle and hostname verification; there is no option to skip verification. With StartTLS the upgrade is the first operation and the connection is refused unless it reports an encrypted state before any bind. (`internal/bridge/ldapconn/ldapconn.go`)
- An empty bind DN or bind password is rejected, and a rejected bind is never retried (a retry can lock the service account). (`internal/bridge/ldapconn/ldapconn.go`)
- A bind password given through `bind_password_env` is removed from the process environment as soon as the config reads it, and the connector transport is started with an explicit allow-list of environment variables (system essentials, proxy settings, its own `TUNNEL_*` settings) rather than the agent's whole environment, so the tunnel process never sees the directory password or the agent credential. (`internal/bridge/config.go`, `internal/supervisor/supervisor.go`)

### Gaps

- Not yet exercised against a real Active Directory with LDAP signing and channel binding enforced. The bind password file and the bridge config are the administrator's files: the agent only reads them, and `doctor` reports who else can read the bind password file (with the `chmod`/`icacls` command that fixes it), but the bridge does not refuse to start on it.

### Tests

- `internal/bridge/ldapconn/ldapconn_test.go`
- `internal/bridge/config_test.go`
- `internal/supervisor/supervisor_test.go`

## T4. A bridge search reads directory data outside the configured scope or exhausts the agent

**Severity:** high · **Status:** mitigated

Even an authentic caller should not be able to read secrets held in the directory (password attributes, LAPS) or objects outside the subtree the customer configured, and a bug or compromise on the Sigilen side should not become full directory read. Filters are attacker-shaped input by the time they reach LDAP, and unbounded searches can exhaust the agent or the domain controller.

### Controls

- The search base must equal or sit under the configured base DN, compared as parsed DNs rather than strings, and must lie in the same naming context as the configured base DN: the nearest naming context that holds it (from the rootDSE's namingContexts and the default, configuration, schema and root domain naming contexts, cached for an hour) must be the one that holds the base DN. On Active Directory a base such as `CN=Configuration,<domain>` or `DC=DomainDnsZones,<domain>` is lexically under a domain-root base DN but belongs to another partition; it is refused. When the naming contexts cannot be read, any base other than the configured one fails closed. Credential verification and its group lookups (including the in-chain search) search only at the configured base DN. (`internal/bridge/search.go`, `internal/bridge/dirinfo.go`)
- For its own use, never returned to a caller, the agent reads lockout policy attributes outside the base DN: `lockoutThreshold` and `lockoutDuration` on the head of the base DN's naming context, and `msDS-LockoutThreshold` and `msDS-LockoutDuration` on the fine-grained password policy named by a user's `msDS-ResultantPSO`. (`internal/bridge/dirinfo.go`)
- The filter is compiled and walked: every attribute in it, and every requested attribute, must be on the configured allow-list; :dn: matches and matching rules outside a short allow-list are refused. (`internal/bridge/search.go`)
- Requested attributes may carry only the range option (`;range=<low>-<high|*>`, digits checked, low not above high); the allow-list check uses the base attribute name, and every other option is refused. (`internal/bridge/search.go`)
- Secret-bearing attributes have a hard-coded never-returned list (AD password data and history, gMSA, trust and LSA secret values, LAPS, BitLocker and TPM, credential roaming, and the OpenLDAP, Samba, Kerberos and FreeIPA password and key attributes), matched case-insensitively on the base name with any option stripped. A listed name is dropped from `ldap.allowed_attributes` when the config loads (the agent still starts; one `bridge_config_secret_attribute_dropped` warning with the names, a `doctor` warning, a count in `status`, a mark in `config show`); a config that names one in `login_attributes`, `default_attributes`, `group_name_attribute` or `user_filter` is refused; a request that names one as a requested attribute or anywhere in the filter (equality, substring, ordering, approximate, presence or extensible-match term) is refused with the same `400 invalid_request` as any name off the allow-list; and every response drops one even if the directory sends it unasked. The bridge's own reads (object GUID, `memberOf`, primary group, rootDSE, lockout policy) are not on the list. Limit: this is a deny-list of known names, not a classifier. An attribute that is not on it (a custom schema attribute holding a secret, or one added in a later schema) is governed only by the customer's allow-list; attribute OIDs cannot be named because neither the allow-list nor the filter check accepts a name that does not start with a letter. (`internal/bridge/neverreturn.go`, `internal/bridge/config.go`, `internal/bridge/config_verify.go`, `internal/bridge/search.go`, `internal/bridge/verify.go`)
- Page size is capped, the request body is capped at 1 MiB, and client errors are generic with a request id; DNs, filters, bind DN and tokens are not logged. (`internal/bridge/search.go`, `internal/bridge/reqauth/reqauth.go`)
- Paged searches keep their LDAP connection open behind a random 128-bit cursor; the directory's paging cookie never leaves the agent. A cursor is bound to the query that created it (base DN, scope, filter, attributes, page size), is used by one request at a time, closes after 60 s idle, after the last page, on any LDAP error and on shutdown, and at most 32 are open: when the table is full a new paged search is refused rather than evicting another caller's. (`internal/bridge/ldapconn/cursor.go`, `internal/bridge/ldapconn/ldapconn.go`)

### Tests

- `internal/bridge/server_test.go`
- `internal/bridge/ldapconn/ldapconn_test.go`
- `internal/bridge/hardening_test.go`: bases in the configuration, schema and DNS naming contexts refused without a search there, the fake directory modelled on AD's partition boundaries, fail-closed when the naming contexts cannot be read.
- `internal/bridge/neverreturn_test.go`: every listed name matched in upper, lower and mixed case and with options; dropped from the allow-list and reported; refused in the sign-in settings and `user_filter`, in requested attributes and in every kind of filter term; absent from search, lookup and sign-in output when the fake directory sends it unasked; the bridge's internal reads untouched.

## T5. A local process reads or abuses the agent's status listener

**Severity:** medium · **Status:** mitigated

The status listener answers on a loopback port, and any local account (or a web page in a local browser, through DNS rebinding) can connect to a loopback port. The full snapshot names the connector, the control plane host, the state file path, the directory server and recent events. It must not be readable without local privilege, must not answer for another origin, and must never expose a credential or become a second door into the bridge.

### Controls

- The listener refuses any non-loopback address, before and after binding, and is a separate listener and handler from the bridge: it serves only `/healthz`, `/readyz`, `/status` and `/events`, never `/v1/*`, and the bridge never serves these paths. (`internal/statusapi/server.go`, `internal/loopback/loopback.go`)
- `/healthz` and `/readyz` carry no detail beyond the overall state and reason codes. `/status` and `/events` need a 256-bit bearer token generated at every start and written owner-only to `status.token` beside the state file (mode 0600; on Windows a protected access list for SYSTEM, Administrators and the agent's account, applied when the file is created, see T14). The server compares SHA-256 digests in constant time, never logs the token, and the file is removed on a clean stop. (`internal/statusapi/server.go`)
- DNS-rebinding defence: a request whose `Host` is not exactly `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>` is refused. Only GET is allowed, responses are `no-store`, there are no CORS headers, and the server has short read, write and idle timeouts. (`internal/statusapi/server.go`)
- The snapshot is built from typed fields with short codes, never error text or URLs with credentials. The control plane is reduced to its host. (`internal/status/status.go`)
- The event ring stores only allow-listed log fields with scalar values, capped in length. A future log line that carries a token, password, Authorization header, filter or DN under any other key cannot put it in the ring. (`internal/status/events.go`)

### Gaps

- An account that can read `status.token` can read the snapshot. That is by design, since such an account (SYSTEM, an administrator, or the agent's own account) can already read the transport credential.
- After a crash or hard kill, `status.token` stays until the next start replaces it. It is useless without a listener on its port, and a different process that took the port would not know the token.

### Tests

- `internal/statusapi/statusapi_test.go`
- `internal/status/events_test.go`
- `cmd/sigilen-agentd/status_cmd_test.go`

## T6. A support bundle or diagnostics archive leaks credentials or directory data

**Severity:** high · **Status:** mitigated

Operators attach support bundles to tickets and email. A bundle that held the transport credential, the agent credential, the bind password, the bind DN or a status token would hand them to anyone who reads the ticket.

### Controls

- Redaction is by allow-list. Every file is built from named fields. The state file is read with a loader that decodes only the connector id and control plane URL and then zeroes the buffer. The bridge config is read with a loader that validates the password source without opening the file or reading the variable. `bind_dn` and `base_dn` are replaced by a marker. (`internal/bundle/bundle.go`, `internal/config/config.go`, `internal/bridge/config.go`)
- `doctor` runs in the bundle without secrets, so the bind and base-DN checks are skipped. `environment.txt` lists only whether known variables are set, never their values, and never looks up the bind password variable. Event fields from the running agent are filtered again against the ring's allow-list. (`internal/bundle/bundle.go`, `internal/doctor/doctor.go`)
- The bundle file is created with mode 0600 and is never written over an existing file without `--force`. The command reminds the operator to review it. (`internal/bundle/bundle.go`, `cmd/sigilen-agentd/status_cmd.go`)
- `diag` (the diagnostics archive) holds the bundle's files plus its own, each built from named fields: host facts, this host's interfaces and addresses, DNS and connection timings, TLS facts (read from the handshake or from its verification error; verification is never turned off), HTTP status and JWKS key count, path-test statistics, the route list, the health report without the transport version tag, a live capture of counts and states, and a manifest. It runs doctor with the bind password, which is held in memory only (as `doctor --bridge-config` does). Proxy URLs are reduced to scheme, host and port. It never reads `bridge-hpke.key`, `console.token` or the state file's credentials, and reads `status.token` only to call the status listener. The archive is written owner-only through `internal/localfile` and never over an existing file without `--force`. Anyone who can read the state folder (and, for the bind test, the bind password source) can create one. (`internal/diag`, `cmd/sigilen-agentd/diag_cmd.go`)

### Gaps

- The bundle still names hosts, addresses, the connector id and the issuer. It is meant to be reviewed before it is shared.
- The diagnostics archive also names this host's network interfaces and addresses, the directory server's names and addresses, its certificate subject, the route list's upstreams and, in `reachability.verbose.json` and `doctor.json`, the connector network's host names. It is a map of part of the customer's network and should be shared only with Sigilen support.

### Tests

- `internal/bundle/bundle_test.go` builds bundles from fixtures with recognisable fake secrets in every secret-bearing field, plus a careless log line, and asserts that none of them occurs in any decompressed entry or in the raw zip.
- `internal/config/config_test.go`, `internal/bridge/report_test.go`
- `cmd/sigilen-agentd/diag_cmd_test.go` runs `diag` end to end against fake endpoints with a planted transport and agent credential, console token, HPKE private key, status token, bind DN and password, base DN, proxy user and password, and a directory user's DN, login and password, and asserts that none occurs in any archive file or the terminal output, that the archive matches its manifest, that every file is well-formed, and that the output file is owner-only; `internal/diag/diag_test.go` covers each collector, including the TLS-inspection finding with an untrusted certificate.

## T7. The connector transport's metrics listener is exposed or spoofed, or the transport changes under the agent

**Severity:** medium · **Status:** mitigated

The connector transport's metrics listener serves `/metrics`, `/ready`, a config endpoint and `pprof` debug handlers. In a container its default address binds every interface. A listener reachable from the network leaks tunnel internals and profiling data. A readiness answer from a process other than the transport would make the agent report a broken tunnel as ready. A transport that updates itself would run a binary the release never pinned or checked, and its raw output would reach the agent's logs unfiltered.

### Controls

- The supervisor always passes `--metrics` with a loopback address: a free `127.0.0.1` port at each start, or an operator-set address that must be loopback. A port taken between choosing and binding costs one restart with a fresh port. The flag takes precedence over `TUNNEL_METRICS`. (`internal/supervisor/supervisor.go`)
- The readiness poller reads only an IP-literal loopback address, uses no proxy, follows no redirects, caps the body, and treats anything it cannot parse as unknown (degraded), never ready. (`internal/tunnelhealth/tunnelhealth.go`)
- The transport is started with `--no-autoupdate`, so it never replaces its own binary. The release pins one version and checks its SHA-256 against checked-in values before packaging it (`third_party/transport/`, `Dockerfile`, `.github/workflows/release.yml`). (`internal/supervisor/supervisor.go`)
- The transport's output is never passed through. The agent reads it line by line and logs neutral events (`agentd_transport_connected`, `agentd_transport_disconnected`, `agentd_transport_log` with scrubbed text); the credential is masked in every line; raw lines are logged and kept (300 lines, for the bundle's separate `debug/` section and the token-protected `/debug/transport`) only with `--log-level debug`. (`internal/supervisor/output.go`, `internal/status/debuglines.go`)

### Gaps

- Another local process could bind the chosen port first and answer `/ready`. That needs local code execution on the agent host. Readiness feeds only status reporting, never an authorisation decision.

### Tests

- `internal/supervisor/run_test.go`
- `internal/tunnelhealth/tunnelhealth_test.go`
- `internal/supervisor/output_test.go`
## T8. The local admin console is used to read secrets, drive the directory, or change the agent

**Severity:** high · **Status:** mitigated

The console runs in the same process as the directory service account and the transport credential. Comparable local consoles have been unauthenticated on loopback and leaked a bind password, let a configuration edit become code execution on restart, accepted cross-site form posts, exposed an export as a GET with side effects, been reachable from web pages by DNS rebinding, and written secrets to logs. Loopback alone is not authentication: any local account, and any web page through a local browser, can reach a loopback port.

### Controls

- Off by default; its own loopback listener and handler, separate from the bridge and the status listener. It never serves `/v1/*`, `/status` or `/events`, and neither of the others serves a console path. (`internal/console/console.go`, `internal/console/http.go`, `cmd/sigilen-agentd/main.go`)
- Authentication is proof of local privilege with no password database. At every start a random 256-bit one-time code is written, with the console address, to `console.token` beside the state file (owner-only, see T14). It is exchanged once through a POST form for a session, and a fresh code immediately replaces it, so the file never holds a used code. Reading the state directory already gives the transport credential, so the console grants that account nothing new, and there is no password to store, guess or leak. The code is never accepted in a URL. The sign-in page, which needs no session, shows the `console url` command with the agent's own program path, which any local account can already read from the process list, but never the state file path, which the status listener serves only with its token; the Support screen shows the command with the state path after sign-in. (`internal/console/console.go`, `internal/console/command.go`, `internal/console/templates/login.html`)
- Sessions: a random 256-bit id in an `HttpOnly; SameSite=Strict; Path=/` cookie named per port, stored only as a SHA-256 digest, 15 minutes idle and 8 hours absolute, at most 4 (the least recently used is evicted), all gone on restart. There is no `Secure` flag because the console is plain HTTP on loopback, where a Secure cookie would never be sent back. Sign-in is rate limited: 5 wrong codes within a minute lock sign-in for a minute, even for the right code. Comparisons are constant time. (`internal/console/console.go`)
- DNS rebinding and cross-site requests: the Host header must be exactly `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>`. Every non-GET needs a same-origin signal and the session's synchronizer token. `Sec-Fetch-Site` must be `same-origin` or `none`, or, when it is absent, `Origin` must be absent or equal `http://<Host>`. `same-site` is refused because another localhost port is same-site, and a cookie is not port-scoped. `Origin: null` is accepted only with `Sec-Fetch-Site: same-origin` or `none`, because Chromium sends it for same-origin form posts under `Referrer-Policy: no-referrer`. The sign-in form uses a double-submit token. GET handlers change nothing; the bundle download is a POST. (`internal/console/http.go`)
- Every response carries a CSP with no script source (`default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`), plus `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, CORP and COOP same-origin. There are no CORS headers. The pages use no script and load nothing from the network. All output goes through `html/template` escaping, and no value is marked safe. (`internal/console/http.go`, `internal/console/templates/`)
- Read-only by design: no configuration editing, import or export, no file-path input, no feature that runs a command, script or hook. The actions are route sync, checks, directory test and lookup, certificate read, bundle, sign-in and sign-out. They are rate limited and time limited, and each is logged as `agentd_console_action` with its name and outcome only. (`internal/console/handlers.go`)
- Secrets are never rendered. The configuration screen shows the bind DN as set or not set and the bind password only as "file" or "environment variable <NAME>". Tokens, session ids, codes, JWTs, and filters or DNs from bridge traffic do not reach any page. The base DN is shown, because the console is authenticated and local and the administrator configured it and needs to see it. The support bundle, which leaves the host, still replaces it with a marker. (`internal/bridge/query.go`, `internal/console/templates/config.html`)
- The directory tools call `bridge.Server.Query` and `Lookup`, which run the same validation as `POST /v1/search` (base DN confinement, attribute allow-list, filter walk, caps). They read one page and never open a cursor. A looked-up value is escaped per RFC 4515 and never concatenated raw. Results and inputs are shown only in the response and never logged. There is no password test. (`internal/bridge/query.go`, `internal/bridge/search.go`)
- The look comes from a third-party stylesheet, the Sigilen design system's prebuilt standalone sheet (MIT, see `THIRD_PARTY_NOTICES`), embedded in the binary and served from `/static/` with the console's own sheet. Both are fixed files compiled in, not fetched or read from disk; a test asserts that neither contains `url(`, `@import` or `expression(`, so the CSP above is unchanged and no page loads anything from outside the console. Pages carry no `style` attribute, no `<style>` or `<script>` element and no inline event handler (tested on every rendered page). Charts are inline SVG built on the server from numbers; their labels go through `html/template` like any other text. (`internal/console/static/`, `internal/console/charts.go`, `internal/console/pages_test.go`)
- The new read-only data are counts, durations, times and public identifiers from the status registry: credential-check results by code, median, 95th-percentile and longest check time over a fixed window, checks in progress, the number of users paused by the failure throttle (never who), heartbeat round trips, the transport's backoff, the directory type and naming-context count, the service account's last bind result, the request-signing key ids (public), and the fields of the last health report (without the transport's version tag). The instrumentation is fixed-size and holds no identity (T9's report is unchanged: none of it is sent). The lookup tool shows the filter it built from the operator's own input, in the response only. (`internal/status/metrics.go`, `internal/console/pages.go`, `internal/console/directory.go`)

### Gaps

- Any local account that can read the state directory can sign in. That is by design.
- Another web application on 127.0.0.1 visited in the same browser receives the console cookie, because cookies are not port-scoped. It cannot use it for a cross-site request (same-site requests are refused and the synchronizer token is required), but a malicious local web server could replay it within the session lifetime. Use a separate browser profile, or sign out.
- Legacy browsers that send neither `Sec-Fetch-Site` nor `Origin` (for example Internet Explorer 11) rely on the synchronizer token, `SameSite` where supported, and Host pinning. A legacy browser that sends `Origin: null` without `Sec-Fetch-Site` is refused. Such a browser also shows the pages largely unstyled: the stylesheets need a current browser. That is a presentation limit, not a security one.
- Without TLS, anything that can read loopback traffic on the host can read a session. That requires local administrator access.

### Tests

- `internal/console/console_test.go` covers code rotation and reuse, rate limit, expiry, the session bound, Host pinning, the CSRF matrix, headers, escaping, secret absence on every GET page, action logging without inputs, filter escaping, the bundle without secrets, and well-formed pages.
- `internal/console/pages_test.go` covers every page needing a session, every page well formed with data, no script, inline handler, inline style or external reference on any rendered page, self-contained stylesheets, escaped chart labels, the transport version tag never rendered, and the bridge pages off without a bridge.
- `internal/console/command_test.go` covers the shell quoting of the sign-in command, the state path absent from the sign-in page and present on the Support screen, and an escaped hostile program path.
- `internal/status/metrics_test.go` covers the fixed-size instrumentation, percentiles on known inputs, and the absence of identities.
- `cmd/sigilen-agentd/console_cmd_test.go`
- `internal/bridge/query_test.go`
## T9. The heartbeat health report leaks data or is trusted for access

**Severity:** medium · **Status:** mitigated

The agent tells the control plane how it is doing every 30 seconds. A careless report could leak customer-network details: paths, host names, directory DNs, error text with URLs. A report that a control plane trusted could let a compromised or misconfigured agent claim a health it does not have and gain something by it.

### Controls

- The health report is built in one pure function from the status snapshot. Every value is clamped and sanitised to the contract: integers forced into range, strings cut to 32 printable ASCII characters, at most 16 reason codes matching `^[a-z0-9_]{1,64}$`, unknown values omitted. It carries only the contract's fields: overall state and reason codes, uptime, OS and architecture, tunnel readiness and connection count, transport version, route counts, bridge on or off with reachability, TLS mode, open cursors and denied-request count, and clock skew. It has no paths, host names, DNs, filters, connector id (the control plane already knows it from the URL and credential), tokens or error text. (`internal/healthreport/healthreport.go`, `internal/heartbeat/heartbeat.go`)
- `heartbeat_failing` is never reported: it can only arrive in a heartbeat that just succeeded, so the agent does not send a stale claim.
- The response is read with a size cap and parsed defensively. An older control plane that ignores `health` is handled as `unknown`, with no error. A rejected report produces one rate-limited warning. (`internal/heartbeat/heartbeat.go`)
- The report is advisory. The control plane must use it only for display and alerting, never to grant access, select routes or relax a check. The agent's own enforcement (route allow-list, bridge token verification) never depends on what the control plane does with it.

### Gaps

- The report is not signed beyond the agent credential that authenticates the heartbeat. An attacker holding that credential can send any health they like. That is acceptable only because the report grants nothing.
- The heartbeat also carries the bridge's public keys (`bridge_keys`, `bridge_response_keys`; not part of the health report). Those are trusted for what they are: the keys Sigilen encrypts passwords to and verifies bridge responses with (T11). The bridge's answers themselves no longer rest on the transport credential alone: they are signed with the response key (T1).

### Tests

- `internal/healthreport/healthreport_test.go`: every clamp; unknown readiness; bridge off; the `heartbeat_failing` rule; 3000 random snapshots checked against an independent re-implementation of the contract, including a key allow-list; no host, path or identifier in the body.
- `internal/heartbeat/heartbeat_test.go`: every response shape, the rate-limited warning, the clock-skew measurement, and contract keys only.
## T10. A user's directory password is exposed on its way to, inside or out of the agent

**Severity:** critical · **Status:** partial

Delegated sign-in (`POST /v1/verify-credentials`) carries the user's real directory password. Who sees it, by design: the Sigilen login page and the tenant Worker see it in clear (the user types it there). The tunnel, the connector network between the Worker and the connector transport, the transport itself, and anything on the customer host that can read the transport's traffic or the loopback hop must not. The agent sees it briefly in memory. The directory receives it inside TLS, as every LDAP simple bind does.

### Controls

- The Worker encrypts the password with HPKE (RFC 9180, base mode) from Go's `crypto/hpke`, one fixed suite with no negotiation: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (ids 32, 1, 3); other ids are refused. Only the agent holds the private key, so the tunnel path carries ciphertext only. (`internal/bridge/credkey/credkey.go`, `internal/bridge/verify_http.go`)
- The private key is generated on first use and kept in `bridge-hpke.key` beside the state file, written owner-only and atomically (on Windows with a protected access list applied at creation, see T14); a key file that other users can read or change is refused on load, on Linux and on Windows. It is never in the bridge config, never logged, and the support bundle never reads it (doctor only stats it there). (`internal/bridge/credkey/ring.go`, `internal/doctor/doctor.go`)
- The plaintext is decrypted into a byte slice, used for the bind, and overwritten when the check returns. The user bind uses its own TLS connection, closed immediately. (`internal/bridge/verify.go`, `internal/bridge/ldapconn/verify.go`)
- An empty password is refused before any LDAP traffic (it would be an RFC 4513 unauthenticated bind, which many servers accept). The bind DN is always the one the service account found; the caller never supplies a DN. (`internal/bridge/verify.go`, `internal/bridge/ldapconn/verify.go`)
- The login, DN, password, ciphertext and returned attributes are never logged. One event per check carries the result code, duration, whether a user was found, and the directory kind; the event ring stores only those fields. (`internal/bridge/verify.go`, `internal/status/events.go`)
- A failed check of a found account returns `account_ref`, an HMAC-SHA256 of the account's objectGUID or entryUUID under a random per-agent key (`bridge-account-ref.key`, stored like `bridge-hpke.key`), so Sigilen can count failures per account rather than per typed spelling. It is opaque without the key, never logged, and never returned for `ok`, `not_found` or `ambiguous`; its presence tells the Worker nothing the result code does not already (the Worker must still not reveal account existence to the user). (`internal/bridge/accountref`, `internal/bridge/verify.go`)
- The console has no form that takes a user's password. The local test is `directory verify` on the command line, which states that it performs a real bind. (`internal/console`, `cmd/sigilen-agentd/bridge_cmd.go`)

### Gaps

- Memory is cleared on a best-effort basis only. Go may copy a slice when it grows, the garbage collector does not zero freed memory, and go-ldap's simple bind takes the password as a Go string (an immutable copy that cannot be overwritten and lives until it is collected). A core dump, swap or a debugger on the agent host can see it. Protecting the host is the customer's job; the agent runs as a non-root user.
- The Worker and the Sigilen login page see the password in clear by design; this control protects only the path from the Worker to the agent.
- The key is not in a hardware or OS key store. Anyone who can read the agent's state directory can decrypt captured ciphertexts made for a key that is still current or in its grace period (each also needs its unused request token, see T12).

### Tests

- `internal/bridge/credkey/credkey_test.go`: worked vector, wrong context, tampering, suite ids, permissions, rotation and grace period.
- `internal/bridge/verify_test.go`: the empty password never reaches the server, the user bind uses its own connection, no secret in logs.
- `internal/bundle/bundle_test.go`: a recognisable key file and a recognisable login, password and DN never reach the bundle, the logs, the event ring or the snapshot.

## T11. The bridge's password-encryption key is substituted

**Severity:** critical · **Status:** partial

If an attacker could make the Worker encrypt to a key the attacker holds, they would read every password and HPKE would protect nothing. The tunnel is the path HPKE defends against, so a key fetched over the tunnel could be swapped by whoever controls that path.

### Controls

- The public key reaches Sigilen only in the agent's heartbeat, on the agent's own HTTPS connection to the control plane, authenticated by the agent credential, as `bridge_keys` (at most two entries: the current key and, during its grace period, the previous one). The bridge has no route that serves its key. (`internal/heartbeat/heartbeat.go`, `cmd/sigilen-agentd/main.go`)
- The key id is the SHA-256 of the raw public key, so a kid cannot be paired with a different key without detection. (`internal/bridge/credkey/credkey.go`)
- The response-signing public key travels the same way, as `bridge_response_keys` (at most two entries; a rotated-out key is published with `not_after`. The bridge signs only with a key the control plane confirmed in a heartbeat answer (`bridge_response_keys`: `stored` or `unchanged`): after a rotation the old key keeps signing until the new kid is confirmed, so the Worker does not meet a kid it cannot know; only with no confirmed key at all (first start, before the first answer after a restart) does it sign with an unconfirmed current key, and the Worker re-fetches the keys on an unknown kid). Its kid is the RFC 7638 thumbprint of the key. (`internal/heartbeat/heartbeat.go`, `internal/bridge/respkey`)

### Gaps

- Anyone holding the agent credential can publish a key of their choosing. The control-plane side (storing and serving `bridge_keys`) is not built yet; it must accept keys only from the heartbeat of the connector they belong to.
- Automatic rotation is not built; rotation is `sigilen-agentd bridge key rotate`.

### Tests

- `internal/heartbeat/heartbeat_test.go`: shape and bound of `bridge_keys`. and `bridge_response_keys`.

## T12. A captured encrypted password is replayed

**Severity:** high · **Status:** mitigated

A ciphertext copied off the wire, from a log or from a crash report could be resent in another request, against another connector or for another user, to sign in without knowing the password.

### Controls

- The HPKE `info` binds the ciphertext to the connector id and the issuer; the AEAD associated data binds it to the request token's `jti` and the exact `login` string. Every field is length-prefixed. A ciphertext opens only inside the request it was made for. (`internal/bridge/credkey/credkey.go`, `internal/bridge/verify_http.go`)
- That request token is single use within its 120 s lifetime (T1's replay cache) and bound to the body's SHA-256. A rotated-out key opens only during its grace period (24 h by default) and is then deleted. (`internal/bridge/reqauth/reqauth.go`, `internal/bridge/credkey/ring.go`)

### Gaps

- T1's per-process replay cache applies: after a restart, or with two agents on one connector, one replay inside the token's lifetime is possible.

### Tests

- `internal/bridge/credkey/credkey_test.go`, `internal/bridge/verify_test.go`: other jti, other login, other connector, other issuer, previous key inside and outside the grace period.

## T13. The bridge is used to lock out or enumerate directory accounts

**Severity:** high · **Status:** partial

Every wrong password the bridge sends counts toward the directory's lockout policy, so a password-guessing run through Sigilen could lock real users out. Different answers or timings for unknown and known users would also let an attacker list valid accounts.

### Controls

- A per-user throttle in the agent: after the failure budget is used up within `auth.failure_window`, further attempts for that user, including one with the right password, are answered `throttled` for the cool-down without contacting the directory. The budget is `auth.max_failures` (default 5), and on Active Directory at most the lockout threshold minus 2 (at least 1): the threshold of the user's fine-grained password policy when the service account can read it, otherwise the domain's `lockoutThreshold`, read at start and again by the first credential check after 5 minutes, so a policy change is followed without a restart (the real-AD re-test found that an hourly refresh let a threshold lowered while the agent ran lock an account). The cool-down is `auth.cooldown` when set, otherwise 15 minutes shortened to the directory's lockout duration, so a user is not held off longer than the directory would. `status` and `doctor` show the budget in force and where it came from, and warn when it was reduced or the policy could not be read. In the first real-AD test (threshold 5, budget 5) the fifth forwarded wrong password locked the account; with the cap the bridge stops after 3. Attempts in flight count toward the limit, so concurrent guesses cannot overshoot it. A success resets the count. The table is keyed by a salted hash of the DN and bounded at 10,000 users; when it is full of users in cool-down, new users are refused rather than a cool-down being forgotten. (`internal/bridge/throttle.go`)
- A global concurrency limit and rate limit on credential checks, separate from search. (`internal/bridge/throttle.go`, `internal/bridge/verify.go`)
- A login that matches no user performs a bind with a non-existent DN and a random password on its own connection before answering, so it costs the same connect, TLS handshake and bind round trip as a wrong password. A login that matches more than one entry binds nobody. (`internal/bridge/verify.go`)
- The precise result (`not_found`, `account_locked`, `password_expired`, ...) goes to the Worker so it can choose the next screen, together with `password_verified`: true only when the directory's answer establishes that the password was correct (`ok`; on non-AD directories `password_expired` and `must_change_password` reported by a draft-behera password policy control, which is sent only after the password validated; on a directory identified as Active Directory the sub-codes 530, 531, 532, 533, 701 and 773). The Active Directory rule rests on measurement, not on a Microsoft guarantee: on 2026-11-22 direct LDAPS binds against Windows Server 2025 returned those codes only with the correct password, a wrong password always gave 52e (also for an unknown UPN), and 775 (locked) came with any password, so 775, 52e and 525 stay `false`. Hardened accounts on Active Directory are `logon_not_permitted` with `password_verified: false` and do not count toward the per-user throttle: sub-code 52f (reported for Protected Users members; not measured), 568 and 569 (Win32 meanings, not measured), and an account whose `userAccountControl` (read with the service account during the user search, not required on the allow-list, never returned unless requested and allowed) has SMARTCARD_REQUIRED, which is never bound as the user; an equalising bind to a non-existent DN keeps that answer's cost like a real bind's. The result code itself tells the Worker that such an account is Protected Users or smart-card only, before the password is proved, like 775 for a locked account; the Worker must not show it to the person. [MS-APDS] 3.1.5 lists the account checks without saying whether they run for a wrong password. `ldap.trust_account_state_codes: false` makes every AD sub-code `false`. The Worker must show account state only when `password_verified` is true; the agent cannot enforce that. (`internal/bridge/verify.go` `mapBindResult`)

### Gaps

- Timing is equalised only for the network round trip. The directory may answer a non-existent DN faster than a password check, the user search itself takes a little time, and `ambiguous` does no bind. An attacker who can time the Worker's responses closely may still tell some cases apart; the Worker should add its own uniform delay and rate limits.
- The throttle is per agent process: it restarts empty, and two agents on one connector count separately. The directory's own lockout remains the backstop. A fine-grained password policy the service account cannot read (the default for the Password Settings Container) falls back to the domain threshold, which may be higher than the user's; failures the user makes elsewhere (workstation logons) also count toward the directory's threshold, which the margin of 2 only partly covers.
- If Microsoft changed Active Directory to return 530, 531, 532, 533, 701 or 773 for a wrong password, `password_verified` would be wrong for those results; the rule is limited to directories that identify as Active Directory and can be turned off.
- `not_found` does not count toward the per-user throttle (there is no user to key it to); the global rate limit applies.

### Tests

- `internal/bridge/verify_test.go`: throttle counts and cool-down without directory contact, reset on success, the equalising bind on `not_found`, no bind on `ambiguous`, rate and concurrency limits, every result code.
- `internal/bridge/verify_test.go` (`TestThrottle*`): table bound and fail-safe eviction, concurrent attempts (CI runs `-race`).
- `internal/bridge/hardening_test.go`: the domain threshold caps the budget (threshold 5: 3 binds, then `throttled` with the 10-minute lockout duration, the right password refused too), the floor of 1, explicit settings kept, a fine-grained policy (and its fallback when unreadable), the policy read once and reported; `password_verified` for each AD sub-code with the right and a wrong password, the switch off, and a non-AD directory.
- `internal/bridge/hardened_test.go`: 52f, 568 and 569 are `logon_not_permitted`, never verified, never throttled past the budget; a smart-card-only account is answered without a user bind (one equalising bind) and without touching the budget; an unreadable, multi-valued or malformed `userAccountControl` leaves the check as before; none of it applies off Active Directory; `userAccountControl` is not returned unless requested and allowed.
- `internal/doctor/lockout_test.go`: the doctor check for no threshold, a reduced budget, an unreadable policy and a non-AD directory.

## T14. Another local account reads the agent's secret files

**Severity:** high · **Status:** mitigated

The state file holds the transport credential and the agent credential, `bridge-hpke.key` decrypts sign-in passwords, `bridge-response.key` signs the bridge's answers, and `status.token` and `console.token` open the status listener and the console. On Windows the mode bits do nothing: a file created with the standard library inherits its folder's access list, so under a shared or loosely set folder `BUILTIN\Users` could read all of them (found in the first real Active Directory test).

### Controls

- Every secret file is written through one helper, atomically (a new temporary file, then a rename). On Unix the temporary file is created with mode 0600. On Windows it is created with `CreateFileW` and a security descriptor from SDDL `O:<sid>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<sid>)`, where `<sid>` is the account running the agent: a protected DACL (nothing inherited) with full control for SYSTEM, Administrators and that account only, applied at creation so the secret never exists with a wider access list; the rename within the folder keeps it. (`internal/localfile`)
- Before loading the state file or the HPKE key, the agent refuses one that anyone else can read or change: on Unix any group or other permission; on Windows an allow entry granting read, write, append, or access-list or owner change to anyone other than SYSTEM, Administrators, OWNER RIGHTS, the file's owner and the agent's account (deny entries and inherit-only entries are ignored; an entry type it cannot parse counts). The error names the command that fixes it. The file is refused, not repaired, because the secret may already have been read: the operator restricts it and rotates the key or re-enrolls. (`internal/localfile`, `internal/config/config.go`, `internal/bridge/credkey/ring.go`)
- `doctor` reports each secret file and the bind password file the administrator supplies from their metadata only, with the exact `chmod` or `icacls` command (SIDs, so it works in any system language). (`internal/doctor/doctor.go`)

### Gaps

- The folder itself is not changed: an account that can write to the state folder can delete or replace a file (for example plant a key; see T11). Keep the folder writable by administrators and the agent's account only.
- The route list cache and the support bundle are not secret and keep the default permissions.
- The owner of a file is trusted (it could change the access list anyway), so a file another account created and owns is accepted.

### Tests

- `internal/localfile/localfile_windows_test.go`: a file written under a folder that grants Users read has a protected DACL with exactly SYSTEM, Administrators and the current account, also after it is replaced; an inherited Users entry is refused with the icacls fix.
- `internal/bridge/credkey/ring_windows_test.go`, `internal/config/config_windows_test.go`, `internal/doctor/fileaccess_windows_test.go`, and the Unix mode tests beside them.

## T15. A request through the connector reaches an upstream that is not on the route allow-list

**Severity:** high · **Status:** partial

The route allow-list says which upstreams on the customer network Sigilen may reach through this connector. While the transport dials each upstream itself, nothing on the customer host checks a request against that list: a control-plane bug, a mis-registered route or a compromised tunnel configuration could point traffic at any host the agent's machine can reach (another internal service, a cloud metadata address, the agent's own status listener or console). Once Sigilen sends requests through the route proxy, the proxy must forward only to listed upstreams. It must also refuse everything when the list cannot be trusted, and must not let a caller choose where it dials.

### Controls

- Off by default (`run --route-proxy-listen`). Its own loopback listener and handler, separate from the bridge, the status listener and the console. A non-loopback address is refused before listening, and the bound address is checked again. (`internal/routeproxy/routeproxy.go`, `internal/loopback`)
- Every request is matched against the list in force by scheme, host and port. The target comes from the Host header (port required) or from an absolute-form request line. Host names are compared case-insensitively and IP literals as IPs; nothing is resolved for matching. A malformed authority (userinfo, a path, a signed or out-of-range port, control characters) is refused. The directory bridge's `first_party` route gets no exception. An upstream with userinfo, a path, a query or a fragment is never matched. CONNECT and upgrade requests are refused, and so is a route that points back at the proxy itself: on the proxy's port, `localhost` or any name under it (any case, with or without the trailing dot), a loopback IP, or `0.0.0.0`/`::`; the dial also refuses a loopback or unspecified address on that port after name resolution. (`internal/routeproxy/routeproxy.go`)
- The proxy fails closed. It refuses everything when nothing was synced or loaded, when the list was emptied (revoked, invalid or unreadable, see `internal/allowlist`), or when the control plane has not confirmed the list for longer than the maximum age (10 minutes by default, 1 minute to 24 hours). The age is measured from the last successful sync, or from the persisted file's modification time after a restart. A modification time more than a minute in the future counts as never confirmed. (`internal/allowlist/allowlist.go`, `internal/routeproxy/routeproxy.go`)
- The dial is pinned. The outbound request goes to the matched route's upstream with the Host header taken from the list. The dialer refuses any address other than that route's `host:port`. No HTTP(S)_PROXY is used, so the environment cannot redirect it. Redirects are returned to the caller and never followed. Connect, TLS handshake and response-header timeouts apply. TLS uses the standard library client with full verification, and there is no option to skip it. (`internal/routeproxy/routeproxy.go`)
- Hop-by-hop headers (Connection and the headers it names, Keep-Alive, TE except `trailers`, Trailer, Transfer-Encoding, Upgrade) and every `Proxy-*` header are removed in both directions, so a caller cannot smuggle proxy credentials or connection options to the upstream, and the upstream cannot send them back. (`internal/routeproxy/routeproxy.go`)
- Logs and status carry reason codes, counts, route names and durations only. A refusal is logged at most once per reason every 10 seconds, so a flood cannot fill the log. No header value, path, query, body or caller-supplied Host is logged. (`internal/routeproxy/routeproxy.go`, `internal/status/status.go`)
- `status`, `status --json` (`route_proxy`) and the console overview show whether the proxy is enforcing and whether it refuses everything. An enabled proxy that is not serving, or that refuses everything, makes the agent degraded (`route_proxy_not_forwarding`). Neither is sent in the health report yet (see T9). (`internal/status/status.go`, `internal/console/pages.go`, `internal/healthreport/healthreport.go`)

### Gaps

- Not effective until Sigilen registers the proxy's address as each route's target and sets the Host header to the route's upstream. Until then, and on installs without `--route-proxy-listen`, the transport still dials upstreams directly.
- The route's `allow.methods` and `allow.paths` are not enforced here. Only scheme, host and port are checked.
- Any local process can send requests to the proxy. It reaches only listed upstreams, which that process could reach directly anyway.
- Host names are resolved by the host's resolver at dial time, so whoever controls the customer's DNS for a listed name controls where it dials.
- https upstreams are verified against the system roots only. A private CA must be in the system store, because there is no CA bundle option.
- WebSocket and other upgraded connections are refused, not proxied.

### Tests

- `internal/routeproxy/routeproxy_test.go`: a listed route is forwarded (plain and verified TLS; an untrusted certificate gives 502); a `first_party` route is matched like any other; an unlisted host, a wrong port, a wrong or unknown scheme, CONNECT and upgrades are refused with 403; a missing, stale (clock and file age) or unreadable list refuses everything; Host spoofs and malformed authorities are refused, and an absolute-form request line wins over the Host header; a route back to the proxy is refused; unusable upstreams are never matched; the dial is pinned; hop-by-hop and `Proxy-*` headers are stripped both ways; a redirect is not followed; non-loopback listen addresses are refused; logs hold no Authorization value, cookie, path, query or caller Host; refusal logs are rate limited.
- `internal/allowlist/freshness_test.go`: the sync time moves only on a confirmed list; it survives a 5xx; after a restart it is the file time; a future file time and a list emptied to deny all count as never confirmed.
- `internal/status/status_test.go`, `internal/healthreport/healthreport_test.go`, `internal/console/pages_test.go`, `cmd/sigilen-agentd/status_cmd_test.go`, `cmd/sigilen-agentd/routeproxy_cmd_test.go`.

## T16. Another local account changes what the packaged service runs, or an installed package weakens the host

**Severity:** high · **Status:** mitigated

The Windows service runs as LocalSystem, and the packages and the chart decide which account runs the agent and what it can reach. A program or state folder that another user can write would run that user's code or configuration with the service's rights. A release file changed on the way would do the same.

### Controls

- The Windows script refuses to install from outside Program Files, refuses a state folder that an ordinary user created, and restricts that folder to SYSTEM and Administrators. The service keeps only `SeChangeNotifyPrivilege`. (`packaging/windows/install-service.ps1`)
- The Linux unit runs as its own account with no capabilities, a read-only system, a system call filter and one writable folder. The package never starts the service before the host is enrolled, and removing it keeps the credentials unless it is purged. (`packaging/linux/`)
- The chart meets the `restricted` Pod Security Standard, mounts no service account token, exposes no port, and shows the enrollment code to the init container only. (`deploy/helm/sigilen-agentd`)
- `enroll --skip-if-enrolled` never replaces a state file that exists but is damaged or readable by others. (`cmd/sigilen-agentd/main.go`)
- Every archive, package, SBOM and the chart is listed in the signed `SHA256SUMS` and has a provenance attestation; the image and the chart are signed by digest. (`.github/workflows/release.yml`)

### Gaps

- LocalSystem can still read every file on the host. A virtual service account would be narrower, but the owner-only access list does not cover it yet.
- The deb and rpm carry no GPG signature and the Windows files no Authenticode signature, so package managers and Windows do not check them by themselves.
- With `enrollment.perReplica`, the init container of each replica can read every unused code in the Secret.

### Tests

- `internal/winsvc/winsvc_windows_test.go`, `cmd/sigilen-agentd/service_cmd_test.go`, `cmd/sigilen-agentd/enroll_skip_test.go`, `deploy/helm/test.sh`, and the `packaging` and `windows` jobs of `.github/workflows/ci.yml`.

## T17. The RADIUS interface lets someone in, or gives away a password

**Severity:** critical · **Status:** partial

The RADIUS interface (preview, off by default) listens on the customer network and answers VPN gateways and firewalls. An Access-Accept opens the network. Anyone who can send a packet to it, sit between a device and the agent, or answer in the tenant's name could try to turn a refusal into an accept, guess passwords, learn a password, or make one sign-in count twice. RADIUS uses MD5 and does not encrypt a packet; the 2024 "Blast-RADIUS" attack forges answers to requests that carry no Message-Authenticator.

### Controls

- Off unless `run` gets a RADIUS config that names the enrolled connector. The config names one address; an unspecified address needs `allow_all_interfaces`. This and the LDAP interface (T18) are the only exceptions to the loopback rule (owner decisions, 23 December 2026). (`internal/radius/config.go`)
- A request is dropped without an answer unless its source address belongs to a device that the tenant lists as enabled and for which this host holds the secret with the listed fingerprint, and unless it carries a valid Message-Authenticator. Every answer carries one as its first attribute. (`internal/radius/server.go`, `internal/radius/wire`)
- MD5 and HMAC-MD5 are used only where RADIUS needs them, from the standard library, in one package; a test refuses the import anywhere else. (`internal/radius/wire/md5.go`)
- CHAP, MS-CHAP and EAP are always refused.
- Shared secrets are 32 random bytes, made on the host, shown once and stored owner-only. Only a SHA-256 fingerprint leaves the host. (`internal/radius/secrets.go`)
- Only the tenant decides. Requests are signed with an ES256 key that only this agent holds. A decision counts only when its signature verifies against the pinned issuer's keys and its type, audience, times, request id, device id and token id match the request; only the exact word `allow` becomes Access-Accept. Anything else gets no answer. There is no cached or offline decision. (`internal/netauth`)
- A repeated packet gets the stored answer and never causes a second decision. The store is bounded; when it is full, new requests are dropped. Requests are limited for each device and in total. (`internal/radius/limits.go`)
- A push approval always shows a number that the person types into the app; the interface has no approval without one. Each request is answered at once. The challenge's State is the tenant's: used once, bound to connector, device and user, at most five challenges. The agent passes it on unchanged and never logs it. (`internal/netauth/answer.go`)
- The person never sees text of the tenant's: the agent holds the prompts and puts in only a number of exactly six digits.
- Two keys for privileged attributes: whatever the console says, this host's config must permit a VLAN, Service-Type and each vendor id. An allow with an attribute that is unknown, out of its limits or not permitted gets no answer, so a session never starts with less restriction than the tenant meant. (`internal/netauth/answer.go`, `internal/radius/config.go`)
- Attributes that RADIUS would encrypt with MD5 (Tunnel-Password, MPPE keys) and everything of vendor 311 are refused at three places: the config, the decision and the packet encoder. (`internal/radius/wire/attributes.go`)
- When the tenant has not confirmed the device list for 10 minutes, nothing is served. The list is never written to disk.
- The password buffer and the packet are cleared after the decision. Logs and status hold the device id, codes, counts and durations, and a challenge's prompt code, never the user name, password, State, number shown, attribute values, shared secret or client address. Drops are logged at most once a minute for each reason and device.

### Gaps

- Someone who can read the path between the device and the agent sees user names, and can attack the shared secret offline; with a random 32-byte secret that is not practical, with a secret typed by hand it is. RADIUS over TLS is not built.
- UDP source addresses can be forged. The Message-Authenticator is the control; the address list only narrows who can try.
- The tenant receives the password over HTTPS, not encrypted to a second key. Go cannot guarantee that no copy of a password stays in memory: the JSON body and strings are freed, not cleared.
- The store of answers is in memory, so a packet repeated across a restart can be decided a second time.
- Two agents that serve one device do not share the store of answers.
- The interface key is a file, not in a hardware or OS key store (as T10).
- Number matching is not phishing resistant: someone who has the password can call the person and read the number out.
- Whoever changes the RADIUS config on this host can permit more attributes; keep it writable by administrators only.
- An attribute's meaning is the device's: a device that ignores a returned VLAN or vendor attribute lets the session in with its own default.

### Tests

- `internal/radius/server_test.go`: through a real UDP socket and an in-process tenant: allow, deny, challenge then allow; each silent drop; repeats; replayed, forged, expired and mismatched decisions; tenant down; stale list; unlisted source; fingerprint mismatch; refused methods; rate, concurrency and shutdown; logs without identities or secrets.
- `internal/radius/format11_test.go`, `internal/netauth/attributes_test.go`, `internal/radius/wire/attributes_test.go`: push approval and each refusal (unknown, reused, another device's and another user's State, too many challenges), repeats of a challenge step, strict attributes and permissions, worked answers, answers too large, an older tenant.
- `internal/radius/radius_test.go`, `internal/radius/wire/wire_test.go`: config rules, secret files, bounds; RFC example packets, fuzzing, the MD5 import rule.
- `internal/netauth/client_test.go`, `internal/netauth/vectors_test.go`, `internal/netauth/ifkey/ifkey_test.go`, `internal/doctor/radius_test.go`, `cmd/sigilen-agentd/radius_cmd_test.go`.

## T18. The LDAP interface lets someone in, gives away directory data, or is brought down

**Severity:** critical · **Status:** partial

The LDAP interface (preview, off by default) listens on the customer network and answers applications that can only use LDAP. A successful bind signs a person in; a search returns names, email addresses and groups. Anyone who can connect could try to guess passwords, read the directory without the right to, forge or replay the tenant's answer, or send malformed messages to a parser that this repository wrote itself.

### Controls

- Off unless `run` gets an LDAP interface config that names the enrolled connector. The config names one address; an unspecified address needs `allow_all_interfaces`. (`internal/ldapserver/config.go`, `internal/netauth/listener`)
- LDAPS only: no clear-text port, and StartTLS is refused, so there is nothing to strip. TLS is `crypto/tls` with version 1.2 as the minimum and no cipher list of its own. (`internal/ldapserver/server.go`)
- A connection from an address that no enabled application lists is closed before the TLS handshake. At most 256 connections, 32 from one address; deadlines for the handshake, an idle connection, a message, an answer and a search; a rate gate for each application.
- Only the tenant decides. Each bind is one signed call and is never repeated. An answer counts only when its ES256 signature verifies against the pinned issuer's keys, it has the type for that kind of answer, and its token id, request id, connection id and application id match. The entries of a search are tied to the signed answer by their SHA-256. Anything else is `unavailable (52)`. There is no stored directory, no stored password and no earlier answer to fall back on. (`internal/netauth/ldap.go`)
- No anonymous access. Before a bind only the root DSE can be read, and it names no tree. A bind with an empty password is refused, never treated as success. A wrong password, an unknown person and a refusal by policy have the same result code.
- An application sees only its own tree. A person's session reads that person's own entry only. A session belongs to one connection, and ends with a new bind, at its end time, and when the tenant changes, disables or removes the application or its addresses, sign-in method or certificate pin.
- One parser for each thing: the agent alone parses DNs and sends typed references; the tenant alone evaluates filters, which the agent passes on in a fixed grammar. (`internal/ldapserver/dn`, `internal/ldapserver/proto`)
- The BER and LDAP codec is strict, knows only the messages that are supported, and bounds size, nesting, filter terms, attributes and controls before it allocates. It is fuzzed, and compared with an independent implementation in tests. A panic in one connection closes that connection only. (`internal/ldapserver/ber`, `internal/ldapserver/proto`)
- A search answer is never cut short in silence: a group that is too large is an error, and a page with one bad entry is refused whole, so an application does not remove people because of a partial list.
- The certificate's key file must be owner-only; it never leaves the host. A bad renewal keeps the old pair. When the certificate expires the interface closes its port and its connections. (`internal/ldapserver/certificate.go`)
- An optional pin of an application's client certificate is checked by the agent and again by the tenant.
- After ten minutes without a confirmed list of applications, nothing is served. The list is never written to disk.
- Logs, status and the heartbeat hold application ids, codes, counts and durations: never a DN, user name, filter, attribute value, password, session, cursor, certificate subject or client address. A refusal never repeats what the client sent and carries at most one of a few fixed texts.

### Gaps

- An application that does not check the certificate can be led to a false server and gives it the passwords. An app password limits the loss to one application.
- An app password is one factor. A code typed after the password can be phished in real time. An approval on the phone is not possible over LDAP.
- An application that is taken over can read every person and group that the tenant shows to it, and sees the passwords typed into it.
- Whoever controls the running agent sees the passwords and entries that pass through it.
- Source addresses narrow who can try; behind address translation many hosts share one. The port answers a TCP connection from anywhere, so a host firewall is still needed.
- With TLS 1.2 the Go defaults still allow ECDHE suites with AES-CBC and SHA-1 for old clients.
- Go cannot guarantee that no copy of a password stays in memory: buffers are cleared, strings and the JSON body are freed, not cleared.
- The limit on wrong passwords is the tenant's. The agent limits the rate only.
- The interface key is a file, not in a hardware or OS key store (as T10).
- DNs contain user names, and the older application may log them.

### Tests

- `internal/ldapserver/server_test.go`: over real TLS connections and an in-process tenant: each row of the protocol table; unlisted source; two applications at one address; forged, mismatched and missing answers; paging; limits and deadlines; ended sessions; certificate renewal, bad renewal and expiry; the client certificate pin; a log scan for identities and secrets.
- `internal/ldapserver/interop_test.go`: the OpenLDAP and OpenSSL command-line tools against the listener (a CI job).
- `internal/ldapserver/ber`, `internal/ldapserver/dn`, `internal/ldapserver/proto`: tables, bounds, fuzz targets, comparison with an independent codec.
- `internal/netauth/ldapvectors_test.go`, `internal/netauth/listener/listener_test.go`, `internal/doctor/ldap_test.go`, `internal/status/ldap_test.go`, `cmd/sigilen-agentd/ldap_cmd_test.go`.

## T19. The bridge's password writes are used to take over directory accounts

**Severity:** critical · **Status:** partial

The bridge can change a person's directory password and, when the operator turns it on, reset one. Whoever can drive these routes, guess through them, or read what passes, could take over accounts, including administrators.

### Controls

- A change is the person's own: one modify that deletes the old `unicodePwd` value and adds the new one. The directory checks the old password; the service account needs no right over anybody. (`internal/bridge/ldapconn/password.go`)
- LDAPS only, checked in the configuration, the advertised ability, the route and the LDAP client; certificate checks are those of every directory connection. (`internal/bridge/config_password.go`, `internal/bridge/abilities.go`)
- A wrong old password, and a write whose outcome is unknown, count in the same failure throttle as a failed sign-in, below the directory's lockout threshold. Nothing is retried. (`internal/bridge/password.go`)
- Reset is off by default. It uses an account of its own, never `ldap.bind_dn`, and refuses protected administrators (`adminCount`), disabled, expired and smart-card-only accounts and anything outside the base DN and user filter, whatever the tenant asks. The critical policy hints control asks the directory to apply the password history. (`internal/bridge/password.go`)
- Both passwords travel encrypted to the bridge's key, bound to the request and to the login or id. They are cleared after use. Logs hold a result code, a reason code and a duration; the directory's diagnostic text is never logged or returned.

### Gaps

- With reset on, the tenant decides who proved a second factor. Someone who controls the tenant can reset the people that the reset account may reset. Limit that account's right to the organizational units that need it.
- `adminCount` is not set on every powerful account (for example an account with rights over a synchronization server). Keep such accounts out of the reset account's organizational units.
- Behaviour was tested against a test double and Samba AD 4.19.5, not yet against Windows Server. Samba accepts the policy hints control and does not apply the history to a reset.
- Copies of a password that go-ldap needs as strings are freed, not cleared (as T10).

### Tests

- `internal/bridge/workforce_test.go`; `internal/bridge/interop_ad_test.go` against a throwaway Samba AD domain controller.

## T20. A wrong or partial directory read makes the tenant remove people, or a read exhausts the directory

**Severity:** high · **Status:** mitigated

The tenant copies people and group members and ends the access of those who left. A read that is cut short, or mixed from two domain controllers, could look like many departures. An unbounded read could load the domain controller or keep people from signing in.

### Controls

- Any error in a call answers `directory_unavailable` with no data. An entry without an id fails the page. (`internal/bridge/changes.go`)
- Pages follow `uSNChanged`, and the last one has no upper end, so somebody who changes during a read is met later in it. A cursor is bound to one domain controller and its database; another one answers `restart`.
- Absence from a list proves nothing: the `confirm` kind says for each id whether it is there, outside the scope, or gone.
- At most 500 entries a page, 200 ids a call and 48 searches for a page, under a rate and concurrency limit apart from the one of sign-ins. Only attributes on the allow-list are returned, and never the secret-bearing ones; refused names are listed.
- Logs hold the kind, counts and codes only.

### Gaps

- When the service account loses read access to an organizational unit, its people look absent. The tenant's limit on mass changes stops that, not the bridge.
- An account that reaches its expiry date changes nothing in the directory, so an incremental read does not show it. Signing in is refused by the directory all the same.

### Tests

- `internal/bridge/workforce_test.go`, `internal/bridge/interop_ad_test.go`.
