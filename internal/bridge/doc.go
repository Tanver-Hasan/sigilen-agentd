// Package bridge is the sigilen-agentd directory bridge: a small loopback
// HTTP server that cloudflared forwards first-party directory requests to.
// It authenticates every request from the tenant auth Worker (package
// reqauth) and translates a narrow JSON API into LDAP operations against the
// customer's directory over LDAPS or StartTLS (package ldapconn).
//
// Routes: GET /v1/health, POST /v1/search, POST /v1/verify-credentials,
// POST /v1/resolve-groups, POST /v1/change-password, POST /v1/reset-password
// and POST /v1/directory-changes.
// Everything else is 404. Every route requires the request token described
// in package reqauth (it binds the method, the path and the SHA-256 of the
// exact body). Every response to an authenticated request is signed (see
// "Response signatures").
//
// # Response signatures (contract shared with the Sigilen service)
//
// Every response the bridge sends after the request token verified (so its
// jti is known) carries the header
//
//	Sigilen-Bridge-Signature: <compact JWS>
//
// on every route (/v1/health, /v1/search, /v1/verify-credentials,
// /v1/resolve-groups) and for every status, including error bodies written
// after authentication (400, 429, 502, 503, ...). A response refused before
// the token verified (401 unauthorized, 404 for an unknown route, a body
// over the size limit, which reqauth refuses as 401) is not signed. The
// signature is added in one place (Server.serveSigned) around the
// authenticated handlers, which buffers the complete response; the bridge
// never streams. A response that cannot be signed is replaced by an
// unsigned 500 internal_error.
//
// JWS protected header (exactly these members):
//
//	{"alg":"ES256","kid":"<kid>","typ":"sigilen-bridge-response+jws"}
//
// Payload (JSON):
//
//	{"jti":"<request token jti>","status":<HTTP status code, integer>,
//	 "body_sha256":"<base64url, no padding, SHA-256 of the exact response body bytes>",
//	 "iat":<unix seconds>}
//
// Key: ES256 (ECDSA P-256, SHA-256; RFC 7518 section 3.4), in
// bridge-response.key beside the state file (owner-only; package respkey),
// created on the bridge's first start. kid is the RFC 7638 JWK thumbprint
// (SHA-256, base64url without padding) of {"crv","kty","x","y"}. The
// public key reaches Sigilen only in the heartbeat's bridge_response_keys
// (package heartbeat), never through the tunnel. "bridge key rotate"
// rotates it together with the HPKE key; the previous key stays published
// with not_after for the same grace period (hpke.previous_key_grace,
// default 24 h). A running agent re-reads the key file on each heartbeat
// and publishes what it holds.
//
// Which key signs: the bridge signs only with a key the control plane has
// confirmed, so the Worker does not meet a kid it cannot know yet. A kid is
// confirmed when a heartbeat that carried it in bridge_response_keys got
// the answer "bridge_response_keys": "stored" or "unchanged"; "rejected",
// "absent", "cleared", a missing member or any other value confirms
// nothing and leaves the signing key as it was. Confirmation is held in
// memory only. The signing key is:
//
//  1. the current key, once it is confirmed;
//  2. otherwise the previous key, while it is within its grace period
//     (before not_after) and confirmed: after "bridge key rotate" the old
//     key keeps signing until a heartbeat answer confirms the new kid
//     (normally within one heartbeat interval, 30 s);
//  3. otherwise the current key, unconfirmed: on a first start (no key was
//     ever confirmed), after a restart until the first heartbeat answer,
//     or when the previous key's grace ran out before the new kid was
//     confirmed. A Worker that meets an unknown kid then re-fetches the
//     connector's keys before deciding.
//
// The status snapshot shows the signing key as bridge.response_key.signing_kid.
//
// Verification (testclient.VerifyResponse is the reference): the header is
// present; the JWS parses with alg ES256 only, one signature, typ
// "sigilen-bridge-response+jws" and a kid; kid names a published key not
// past its not_after; the signature verifies; jti equals the request
// token's jti, status the HTTP status received, body_sha256 the SHA-256 of
// the body bytes received; iat is within the verifier's window of its
// clock (the reference client allows 120 s either way). Unknown payload
// members are ignored. Anything else: the response is not trusted.
//
// Worked vector (TestWorkedVector in package respkey). Private key d (hex;
// the P-256 key of RFC 6979 appendix A.2.5):
//
//	c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721
//
// gives
//
//	x   = YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y
//	y   = eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk
//	kid = DOvxvJiAdIqVWIkFt5hDtCunXLF0BV4-JGv4f-ALSm0
//
// (kid = base64url(SHA-256(`{"crv":"P-256","kty":"EC","x":"<x>","y":"<y>"}`))).
// For a request with jti "8f14e45f-ceea-467f-a8a5-5e1d2c3b4a59" answered
// with status 200 and the body {"status":"ok"} (15 bytes, body_sha256
// op7isVxJQxHFJSF2bkSvVqOtIkjnqKtGXlIGRjwT0og) at iat 1796083200, the
// payload is
//
//	{"jti":"8f14e45f-ceea-467f-a8a5-5e1d2c3b4a59","status":200,"body_sha256":"op7isVxJQxHFJSF2bkSvVqOtIkjnqKtGXlIGRjwT0og","iat":1796083200}
//
// and this JWS (one of many: ECDSA signatures are randomised, so check that
// it verifies, not its bytes) verifies with the key above and fails with
// any other jti, status or body:
//
//	eyJhbGciOiJFUzI1NiIsImtpZCI6IkRPdnh2SmlBZElxVldJa0Z0NWhEdEN1blhMRjBCVjQtSkd2NGYtQUxTbTAiLCJ0eXAiOiJ2ZXJpZnl4LWJyaWRnZS1yZXNwb25zZStqd3MifQ
//	.eyJqdGkiOiI4ZjE0ZTQ1Zi1jZWVhLTQ2N2YtYThhNS01ZTFkMmMzYjRhNTkiLCJzdGF0dXMiOjIwMCwiYm9keV9zaGEyNTYiOiJvcDdpc1Z4SlF4SEZKU0YyYmtTdlZxT3RJa2pucUt0R1hsSUdSandUMG9nIiwiaWF0IjoxNzk2MDgzMjAwfQ
//	.vSOgT6v_M_gXJisc7Hzb2QUTMGxmFgbfu7f1JRqcJzkv8J1GvPvUKmffLFRWUkMWWgc7IspncAYUEDEajulK0Q
//
// (shown on three lines; the header value is the one line with no white
// space).
//
// # POST /v1/search: scope
//
// base_dn must equal or be under ldap.base_dn (compared as parsed DNs) and
// must lie in the same naming context as ldap.base_dn: the nearest naming
// context that holds it (from the rootDSE's namingContexts,
// defaultNamingContext, configurationNamingContext, schemaNamingContext and
// rootDomainNamingContext, read with the service account and cached for an
// hour) must be the one that holds ldap.base_dn. So with base DN
// DC=corp,DC=example a base of CN=Configuration,DC=corp,DC=example or
// DC=DomainDnsZones,DC=corp,DC=example is refused (400 invalid_request,
// reason base_dn_other_naming_context) although it is lexically under the
// base. When the naming contexts cannot be read, any base other than
// ldap.base_dn itself fails with 502 directory_unavailable (fail closed).
// Credential verification and group resolution look users up only under
// ldap.base_dn.
//
// # POST /v1/verify-credentials (contract shared with the Sigilen service)
//
// Delegated authentication: the Worker sends the identifier the user typed
// and the user's password, encrypted to the bridge's HPKE key (package
// credkey: suite, key id, info and AAD byte layout, worked vector). The
// bridge finds the user with its service account, binds as the found entry
// on a separate connection, and returns a normalised result.
//
// Request body (JSON, unknown members rejected, at most 1 MiB):
//
//		{
//		  "login": "<identifier the user typed>",
//		  "login_attributes": ["userPrincipalName", "sAMAccountName", "mail"],
//		  "password": {"kid": "...", "enc": "<base64url>", "ct": "<base64url>",
//		               "kem": 32, "kdf": 1, "aead": 3},
//		  "attributes": ["mail", "givenName"],
//		  "groups": "none" | "direct" | "nested"
//		}
//
//	  - login: required. Leading and trailing white space is ignored for the
//	    lookup; 1 to 256 characters remain. A NUL or any other control
//	    character (Unicode category Cc) left after trimming is refused with
//	    400 invalid_request (logged reason bad_login) before the directory is
//	    contacted: it is not escaped and searched for. The HPKE associated
//	    data uses the member exactly as sent (untrimmed).
//	  - login_attributes: optional subset of the configured login_attributes
//	    (default: all of them). The user is looked up under the base DN with
//	    (&<user_filter>(|(<attr1>=<login>)(<attr2>=<login>)...)), the login
//	    escaped per RFC 4515. Any attribute may match; two or more distinct
//	    entries are "ambiguous" and nobody is bound.
//	  - password: required. kid names the bridge key (current, or the previous
//	    one during its grace period); enc is the 32-byte HPKE encapsulated key
//	    and ct the ciphertext (password plus 16-byte tag), both base64url
//	    without padding. kem/kdf/aead are optional; when present they must be
//	    32, 1 and 3. The plaintext is the password's UTF-8 bytes (1 to 1024).
//	  - attributes: optional subset of ldap.allowed_attributes returned for the
//	    user (default: the config's default_attributes).
//	  - groups: optional, default "direct".
//
// Response 200 for every completed check (the Worker tells transport and
// input errors, which are non-200, from authentication outcomes):
//
//	{
//	  "result": "ok" | "invalid_credentials" | "not_found" | "ambiguous" |
//	            "account_disabled" | "account_locked" | "password_expired" |
//	            "must_change_password" | "account_expired" |
//	            "logon_not_permitted" | "directory_unavailable" | "throttled",
//	  "password_verified": true | false,
//	  "user": {"dn": "...", "object_guid": "<uuid>", "attributes": {...}},  // only for "ok"
//	  "groups": [{"dn": "...", "object_guid": "<uuid>", "name": "...",     // only for "ok" when groups != "none"
//	              "primary": true,             // optional: the primary group only
//	              "guid_unavailable": true}],  // optional: object_guid absent because it could not be read
//	  "groups_mechanism": "member_of" | "in_chain" | "direct_fallback",  // optional: with "groups"
//	  "groups_truncated": true,          // only when nested_group_limit was reached
//	  "groups_fallback": "direct",       // only when "nested" was asked of a non-AD directory
//	  "retry_after_seconds": 900,        // only for "throttled"
//	  "account_ref": "<base64url>",      // optional: found account, failed check (below)
//	  "directory": {"kind": "active_directory" | "ldap" | "unknown"}
//	}
//
// primary, guid_unavailable and groups_mechanism are additive and optional:
// an older bridge omits them, and a reader must treat them as absent
// (false, unknown) then.
//
// account_ref (additive, optional; an older bridge omits it) is an opaque
// per-account reference so the Worker can count failures per account
// rather than per typed spelling: the UPN, sAMAccountName and mail of one
// account give one reference, two accounts give two. It is present when the
// bridge found exactly one entry and the check did not succeed:
// invalid_credentials, account_disabled, account_locked, password_expired,
// must_change_password, account_expired, logon_not_permitted, and throttled
// (the throttle answers after the user lookup, so the account is resolved
// then too). It is never present on ok (the Worker has user.object_guid),
// not_found (including AD sub-code 525 after the lookup), ambiguous or
// directory_unavailable, and it is omitted when the account's immutable id
// cannot be read or the directory kind is unknown.
//
//	account_ref = base64url_nopad(HMAC-SHA256(key,
//	                "sigilen-agentd account_ref v1" || 0x00 || id))
//
// id is objectGUID as a lower-case UUID on Active Directory and entryUUID
// (lower-cased; it must be a UUID) on any other directory. key is 32 random
// bytes generated on first use in bridge-account-ref.key beside the state
// file (owner-only, refused when too open, never logged, never in the
// support bundle). The reference is stable across restarts and changes only
// if that file is deleted; it means nothing without the key and differs
// between agents. Worked vector (package accountref, TestWorkedVector): key
// 000102...1e1f (the bytes 0x00 to 0x1f), id
// "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1" give
// "Ba2bK7s6zE_SmmQTUMlrSLtRZatMscwsmuO8do0VSfY". The local "directory
// verify" command has no key and never shows it.
//
// attributes use the /v1/search form ({"values": [...], "encoding":
// "base64"?, "uuid": "..."?}). object_guid (the user's, and each group's)
// is the entry's immutable id as a lower-case canonical UUID, chosen the
// same way whatever order or case the directory returns: objectGUID (16
// bytes, read as ldapconn.GUIDToUUID does) whenever the entry carries one,
// on any directory; otherwise, except on Active Directory, entryUUID (RFC
// 4530), lower-cased; "" when neither is readable or entryUUID is not a
// canonical UUID. A directory other than Active Directory that holds only
// objectGUID therefore returns that, and one that holds both returns
// objectGUID (usually what an earlier bridge, which took whichever came
// first, returned there: directories tend to list operational attributes
// such as entryUUID last).
// POST /v1/resolve-groups looks up exactly these ids.
// Group names come from group_name_attribute; a memberOf value outside the
// base DN is returned with its DN and its first RDN's value as name, and,
// because the bridge never reads outside the base DN, with
// guid_unavailable: true and no object_guid (no id is ever made up); the
// same flag marks any group whose id could not be read. On Active Directory
// the user's memberOf is read in full through range retrieval (past
// MaxValRange, 1500 values), up to nested_group_limit; groups_truncated is
// set when the limit stops it.
//
// groups_mechanism says how the list was built. "member_of": the user's
// memberOf values, the groups under the base DN whose member attribute
// holds the user's DN, and on Active Directory the primary group.
// "in_chain" (Active Directory, groups "nested"): the groups under the base
// DN that contain the user through LDAP_MATCHING_RULE_IN_CHAIN
// (member:1.2.840.113556.1.4.1941:=<user DN>), plus memberOf and the
// primary group. "direct_fallback": "nested" was asked of a directory that
// is not Active Directory and "member_of" was used (groups_fallback is
// "direct" too, as before). The primary group (Active Directory
// primaryGroupID, resolved to the group whose objectSid is the domain SID
// plus that RID) is marked "primary": true; its own nesting is not
// expanded.
//
// Result codes. On Active Directory a refused bind's diagnostic sub-code
// decides: 525 not_found, 52e invalid_credentials, 52f, 530, 531, 568 and
// 569 logon_not_permitted, 532 password_expired, 533 account_disabled, 701
// account_expired, 773 must_change_password, 775 account_locked. Otherwise
// LDAP result 49 or 48 is invalid_credentials, 50, 53 and 19 are
// logon_not_permitted, 32 is not_found, and anything else, including a
// connection failure, is directory_unavailable. "throttled" means the bridge
// refused without contacting the directory because the user reached the
// failure budget within auth.failure_window; it lasts the cool-down, and a
// correct password during the cool-down is refused too (never forwarded).
// The budget is auth.max_failures, capped on Active Directory at the
// lockout threshold minus 2 (at least 1): the threshold of the user's
// fine-grained password policy (msDS-ResultantPSO, then
// msDS-LockoutThreshold) when the service account can read it, otherwise
// the domain's lockoutThreshold on the head of the naming context that holds
// the base DN; read at start and again by the first check after 5 minutes (so a
// policy change is followed without a restart). The cool-down is
// auth.cooldown; when auth.cooldown is not set it is shortened to the
// directory's lockout duration (lockoutDuration or msDS-LockoutDuration, at
// least 1 minute), so a user is never held off longer than the directory
// itself would. The precise code is returned to the Worker so it can pick
// the right screen; the Worker must not reveal account state (locked,
// disabled, expired, not found) to a user who has not proved the password.
//
// password_verified (always present) is true only when the directory's
// answer establishes that the supplied password was correct: always for
// "ok"; for "password_expired" and "must_change_password" when a non-AD
// directory says so with a draft-behera password policy control
// (passwordExpired, changeAfterReset), which that draft sends only after
// the password validated; and on a directory identified as Active
// Directory (supportedCapabilities holds 1.2.840.113556.1.4.800) for the
// sub-codes 530, 531, 532, 533, 701 and 773, unless
// ldap.trust_account_state_codes is false. It is false for 775 (returned
// whatever the password), 52e, 525, 52f, 568, 569 and any other code, for
// the smart-card rule below, and for not_found,
// ambiguous, throttled and directory_unavailable. The Worker may show
// account state only when password_verified is true.
//
// Evidence for the Active Directory rule (assumption, measured): on
// 2026-11-22 direct LDAPS simple binds against Windows Server 2025 returned
// 530 (logon hours), 531 (workstation), 532 (password expired), 533
// (disabled), 701 (account expired) and 773 (must change) only with the
// correct password; a wrong password always gave 52e, and an unknown user
// bound by UPN also gave 52e; 775 (locked) came with any password.
// Microsoft documents the meaning of these codes but not, for LDAP simple
// bind, that the password is checked first ([MS-APDS] 3.1.5 lists the
// account checks without that ordering; see mapBindResult). An operator who
// does not accept the measurement sets ldap.trust_account_state_codes to
// false; the behaviour should be re-measured on new Windows Server releases.
//
// Hardened Active Directory accounts (directories identified as AD only).
// 52f is ERROR_ACCOUNT_RESTRICTION (Win32 1327 = 0x52f): a domain controller
// returns it to a simple bind by a member of Protected Users, whose accounts
// cannot use the NTLM path a simple bind takes. Measured on 2026-11-23
// against Windows Server 2025 (domain functional level 2016): a Protected
// Users member got 52f with the right password and with a wrong one, and
// badPwdCount stayed 0 in both cases (a control account got ok, and
// invalid_credentials with badPwdCount 0 to 1); an account with
// SMARTCARD_REQUIRED was answered without a bind and its badPwdCount stayed
// 0. 568 and 569 below are not measured. 568 is ERROR_TOO_MANY_CONTEXT_IDS (1384
// = 0x568: the logon token would hold too many security ids, that is too
// many group memberships) and 569 is ERROR_LOGON_TYPE_NOT_GRANTED (1385 =
// 0x569: the account lacks the logon right, for example "Deny access to
// this computer from the network"). All three are logon_not_permitted with
// password_verified false whatever ldap.trust_account_state_codes says,
// because it is not known whether the password was checked first; and none
// of them counts as a wrong password in the failure throttle, since the
// directory did not judge the password wrong. Before this mapping, 52f fell
// through to result 49 and was reported as invalid_credentials and counted.
// The local log event and "directory verify" name the cause (the Cause field
// of VerifyResult); the HTTP response does not.
//
// Smart card. On Active Directory the user search also reads
// userAccountControl, for the bridge's own use (it is not required on the
// allow-list and is returned only when requested and allowed, like any
// attribute). When it is readable, a single valid integer, and has
// SMARTCARD_REQUIRED (0x40000), the account's password is random and no
// password can sign it in: the bridge answers logon_not_permitted,
// password_verified false, without binding as the user and without
// touching the failure budget. When it is absent (for example the service
// account may not read it), multi-valued or malformed, the check runs as
// before. Timing: skipping the user bind would make this answer faster than
// a bind, so the bridge performs the same equalising bind as for not_found
// (a non-existent DN under the base DN, a random password, on its own
// connection: no account's lockout counter moves). The answer's cost then
// matches a real bind's. That matters little, because the result code
// itself (logon_not_permitted instead of invalid_credentials) already tells
// a caller who does not know the password that the account is smart-card
// only, as 52f tells that it is in Protected Users and 775 that it is
// locked; that disclosure is to the authenticated Sigilen Worker, which
// must not show account state to a user who has not proved the password
// (password_verified is false here).
//
// Errors (non-200, body {"error": "<code>", "request_id": "..."}): 400
// invalid_request (bad input, unknown kid, decryption failure; the specific
// reason is logged only), 401 unauthorized, 429 rate_limited
// (auth.rate_per_minute), 503 busy (auth.max_concurrent), 503
// not_configured (no HPKE key or no login attributes).
//
// A login that matches no user performs a bind with a non-existent DN and a
// random password before answering, so it costs the same connect, TLS and
// bind round trip as a wrong password.
//
// # POST /v1/resolve-groups (contract shared with the Sigilen service)
//
// Returns the groups and account state of a user the Worker already knows,
// by the user's immutable id, without a password: for example to refresh
// group claims of a session or a token. The bridge reads everything with
// its service account and never binds as the user. Same request token
// (method, path and body hash bound), same 1 MiB body limit, unknown JSON
// members rejected.
//
// Request body:
//
//	{
//	  "object_guid": "<uuid>",
//	  "groups": "direct" | "nested"
//	}
//
//	  - object_guid: required. A canonical UUID (8-4-4-4-12 hexadecimal
//	    digits), in either case: it is lower-cased before use. It is the
//	    value /v1/verify-credentials returns as user.object_guid. Any other
//	    form (braces, no hyphens, a urn:uuid: prefix, missing) is 400
//	    invalid_request (logged reason bad_object_guid) before the
//	    directory is contacted.
//	  - groups: optional, default "direct". "nested" as in
//	    /v1/verify-credentials. "none" is refused with 400 invalid_request
//	    (reason groups_none): the route exists to return groups.
//
// Lookup: one subtree search under ldap.base_dn with the service account,
// filter (&<user_filter>(objectGUID=<the 16 GUID bytes, every byte
// escaped>)) on Active Directory and
// (&<user_filter>(|(objectGUID=<the same bytes>)(entryUUID=<uuid>)))
// elsewhere, matching both ids verify-credentials can return there (a
// schema without objectGUID evaluates that half as Undefined). Two entries
// matching is ambiguous. The directory kind comes from the rootDSE (as for
// verify-credentials); when the rootDSE cannot be read the result is
// directory_unavailable, since the id attribute is not known.
//
// Worked example (Active Directory, default user_filter): object_guid
// "00112233-4455-6677-8899-aabbccddeeff" is the objectGUID byte string
// 33 22 11 00 55 44 77 66 88 99 aa bb cc dd ee ff (the first three fields
// little-endian, as ldapconn.GUIDToUUID reads them; ldapconn.UUIDToGUID is
// the inverse), searched with
//
//	(&(&(objectCategory=person)(objectClass=user))(objectGUID=\33\22\11\00\55\44\77\66\88\99\aa\bb\cc\dd\ee\ff))
//
// A user found there, enabled, direct member of Staff and with primary group
// Domain Users, gives:
//
//	{"result": "ok", "account_enabled": true, "account_state_known": true,
//	 "groups": [{"dn": "CN=Staff,OU=Groups,DC=corp,DC=example",
//	             "object_guid": "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1", "name": "Staff"},
//	            {"dn": "CN=Domain Users,CN=Users,DC=corp,DC=example",
//	             "object_guid": "b3b3b3b3-b3b3-b3b3-b3b3-b3b3b3b3b3b3", "name": "Domain Users",
//	             "primary": true}],
//	 "groups_mechanism": "member_of",
//	 "directory": {"kind": "active_directory"}}
//
// Response 200 for every completed lookup:
//
//	{
//	  "result": "ok" | "not_found" | "out_of_scope" | "ambiguous" |
//	            "directory_unavailable" | "throttled",
//	  "account_enabled": true | false,      // only for "ok"
//	  "account_state_known": true | false,  // only for "ok"
//	  "groups": [...],                      // only for "ok": the verify-credentials group objects
//	  "groups_mechanism": "member_of" | "in_chain" | "direct_fallback",  // only for "ok"
//	  "groups_truncated": true,             // only when nested_group_limit was reached
//	  "groups_fallback": "direct",          // only when "nested" was asked of a non-AD directory
//	  "retry_after_seconds": 30,            // only for "throttled"
//	  "directory": {"kind": "active_directory" | "ldap" | "unknown"}
//	}
//
// Groups are built exactly as for /v1/verify-credentials (the same code:
// memberOf in full through range retrieval, member, in-chain for "nested"
// on Active Directory, the primary group, nested_group_limit truncation,
// guid_unavailable for memberOf values outside the base DN, the non-AD
// fallback).
//
// Results:
//
//   - ok: exactly one entry under ldap.base_dn matches.
//   - not_found: no entry under ldap.base_dn matches, and none with that id
//     is known elsewhere in the naming context (see out_of_scope).
//   - out_of_scope: no entry under ldap.base_dn matches, but an entry with
//     that id exists in the naming context that holds ldap.base_dn,
//     outside ldap.base_dn or not matching user_filter (for example a
//     group, or a user moved out of the synchronised OU). The bridge finds
//     out with a second subtree search at the head of that naming context
//     with the id assertion alone, requesting no attributes ("1.1"); the
//     entry's DN is used only to check it lies in that naming context and
//     is never returned or logged. When the naming contexts cannot be read
//     (or none holds the base DN) the answer is not_found: the bridge never
//     claims out_of_scope without evidence. A failed second search is
//     directory_unavailable.
//   - ambiguous: two or more entries under ldap.base_dn match (not expected
//     for a GUID; no groups are read).
//   - directory_unavailable: the directory could not be reached or a read
//     failed.
//   - throttled: part of the result set so a Worker handles it, but this
//     bridge does not return it: the per-user password failure throttle
//     does not apply (no password is checked). Lookups go through the same
//     global gate as credential checks (auth.rate_per_minute,
//     auth.max_concurrent; one bucket shared by both routes), which answers
//     429 rate_limited or 503 busy like /v1/verify-credentials.
//
// account_enabled (Active Directory): false when userAccountControl has
// ACCOUNTDISABLE (0x2), or when accountExpires is set (neither 0 nor
// 0x7FFFFFFFFFFFFFFF) and is not after the bridge's clock (FILETIME, 100 ns
// intervals since 1601-01-01 UTC); otherwise true, with
// account_state_known true. A locked-out account is not disabled: lockout
// is temporary, ends by itself or by an administrator, and is not read here.
// Password expiry is not read either. When userAccountControl cannot be
// read or either attribute cannot be parsed, account_enabled is false and
// account_state_known false (fail closed). On any other directory there is
// no portable account state: account_enabled is true and
// account_state_known false, and the Worker decides.
//
// Logging: one event, bridge_resolve_groups, with result, duration_ms,
// directory_kind, group_count and groups_truncated only. Never the id, a
// DN, a filter or a group name. Rejections log bridge_resolve_rejected with
// a reason code.
//
// Errors (non-200, body {"error": "<code>", "request_id": "..."}): 400
// invalid_request, 401 unauthorized, 429 rate_limited, 503 busy, 503
// not_configured (the directory client cannot open service-account
// sessions). No HPKE key or login attribute is needed.
//
// # Abilities (negotiation)
//
// GET /v1/health carries "abilities": the newer things this bridge can do
// with its configuration and directory (abilities.go): "password_change",
// "password_reset", "directory_sync", "token_groups". The Worker calls a
// newer route only when its ability is listed. An older bridge has no such
// member and answers 404 not_found on the routes below; both mean "update
// the connector". The list is empty while the directory is unreachable.
// There is no version number to compare. testdata/workforce-contract.json
// holds an answer of each route, recorded by TestWorkforceContract; the
// Sigilen service tests its client against a copy.
//
// # POST /v1/change-password (ability password_change)
//
// The user's own password change, for a password that expired or must be
// changed. Active Directory over ldaps:// only (never StartTLS).
//
//	{"login": "<as typed>", "login_attributes": [...],
//	 "old_password": {<password object>}, "new_password": {<password object>}}
//
// The password objects are those of /v1/verify-credentials, both sealed
// with the same info and associated data (the token's jti and the login as
// sent). The bridge finds the user as /v1/verify-credentials does and sends
// one modify of unicodePwd that deletes the old value and adds the new one,
// on the service account's connection. The directory judges the old
// password and its whole policy; the service account needs no right over
// the user. Nothing is retried.
//
// Response 200: {"result", "reason", "policy", "retry_after_seconds",
// "account_ref", "directory"}. result is one of PasswordResults:
//
//   - ok
//   - invalid_credentials: the old password is wrong. It counts in the same
//     failure budget as a failed sign-in, and a full budget answers
//     throttled on both routes. So does outcome_unknown.
//   - password_rejected with reason too_short, too_recent, too_simple,
//     used_or_banned (every rule the bridge can read passes: the history or
//     a banned-password filter) or policy (the policy is unreadable). Active
//     Directory gives one code for all of them; the reason is the first rule
//     the bridge finds broken and only explains the directory's refusal.
//   - not_permitted: "User cannot change password", or no such right.
//   - outcome_unknown: the connection broke after the write was sent. The
//     password may have changed.
//   - not_supported: not Active Directory or not over LDAPS.
//   - not_found, ambiguous, account_disabled, account_locked,
//     account_expired, logon_not_permitted (smart card only), throttled,
//     directory_unavailable: as on sign-in. They do not prove the password,
//     so the Worker shows an account state only when the sign-in just before
//     proved it.
//
// policy {"min_length", "history", "min_age_seconds", "complexity"} is the
// user's readable password policy (the fine-grained one when it applies).
//
// # POST /v1/reset-password (ability password_reset; off by default)
//
//	{"object_guid": "<uuid>", "new_password": {<password object>}}
//
// A reset without the old password, only when the configuration has
// password_reset: a separate account with the Reset Password right. The
// associated data binds the object_guid exactly as sent in place of the
// login. The Worker calls it only after the user proved a second factor.
// The write carries the policy hints control (critical), so that the
// password history and minimum age apply. Refused whatever the Worker says:
// adminCount set (protected administrators), disabled, expired and
// smart-card-only accounts, and anything outside base_dn and user_filter.
// It does not unlock an account. The response is that of change-password
// (never invalid_credentials or account_ref).
//
// # POST /v1/directory-changes (ability directory_sync)
//
// Reads for a copy of the directory's people. Active Directory only. It has
// a rate and concurrency limit of its own, so a long read never keeps
// people from signing in. Members: kind, cursor, limit (1 to 500, default
// 200), attributes, group_guid, object_guids (at most 200), query. The
// result is ok, directory_unavailable, not_supported, restart or
// group_not_found. A failed read never gives a part of an answer.
//
//   - kind "people": {"people": [{"object_guid", "state", "attributes",
//     "manager_guid"}], "cursor", "more", "attributes_refused"}, everybody
//     under base_dn who matches user_filter, in the order they last changed
//     (uSNChanged). more true: ask again with cursor. more false: the read is
//     complete and cursor starts the next incremental read. A page can be
//     empty with more true. A person who changes during a read is met again
//     later in it, never missed. state is active, disabled, expired or
//     unknown. An account that expires changes nothing in the directory, so
//     only a read without a cursor shows it. Deleted people are not listed:
//     use confirm.
//   - kind "members" with group_guid: {"members": [<object_guid>], "cursor",
//     "more"}: the people in the group, directly, through nested groups, or
//     by primary group (of the group itself; of Domain Users and Domain
//     Guests also when nested). Ids can repeat.
//   - kind "confirm" with object_guids: {"presence": {"<id>": "present" |
//     "out_of_scope" | "not_found"}}. out_of_scope: it exists in the naming
//     context, outside base_dn or user_filter.
//   - kind "groups" with query (a name prefix) or object_guids: {"groups":
//     [{"object_guid", "name"}], "more"}.
//
// The cursor needs no state in the bridge. Change numbers belong to one
// domain controller, so restart means that another controller answered (or
// this one was restored): the caller begins again without a cursor. Name
// one controller in ldap.url, not the domain, to avoid it.
//
// Logging: one event for each call (bridge_change_password,
// bridge_reset_password, bridge_directory_changes) with result, reason
// code, counts, duration and directory kind only.
//
// # nested_groups_method
//
// "in_chain" (default) or "token_groups": how "nested" groups are found on
// Active Directory. tokenGroups is one base read plus one indexed search
// for each 50 groups, whatever the size of the directory
// (groups_mechanism "token_groups"). It has security groups only and
// includes the nesting of the primary group.
package bridge
