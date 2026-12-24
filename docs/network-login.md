# Network login over RADIUS: operator's guide

For the administrator of the host that runs `sigilen-agentd`. LDAP for older applications has [its own part below](#ldap-for-older-applications-operators-guide). The RADIUS interface is a preview. Its config keys, commands and setup steps are in the [README](../README.md#radius-preview); this guide covers what people see, what a device may be given, and what to check when a sign-in does not work.

## Update the tenant first

This agent speaks network login wire format 1.2 and does not fall back to 1.1 or 1.0. For RADIUS, 1.2 differs from 1.1 in the version number only. **Against a tenant that does not know 1.2 it answers no device.** `sigilen-agentd status` then shows `bad_request` or `wire_mismatch` on the `radius list` line, and the reason `radius_not_serving`. The other direction works: an updated tenant still answers older agents, but refuses sign-ins that need something new (a push approval, a VLAN, `Service-Type`, vendor attributes).

## How a sign-in proceeds

The console sets, for each device, how people prove who they are. The agent only carries it out.

| The device asks for | What the person sees |
| --- | --- |
| An authenticator code after the password | `Enter the code from your authenticator app` |
| An approval in the Sigilen app | `Open the Sigilen app on your phone and enter 482913 there. Then type ok here.` |
| The same, not approved yet | `Not approved yet. Enter 482913 in the Sigilen app, then type ok here.` |

For an approval, the person types the number from the VPN prompt **into the app**, approves there, and then answers the prompt with `ok`, any other text, or nothing. What they type at the prompt is not read. They can be asked up to five times; after that, or when the approval has expired, the sign-in is refused and they start again.

There is no approval without a number, and the agent never keeps a device waiting for a phone. A device that cannot show a RADIUS challenge treats it as a refusal; choose another method for it in the console.

An access pass from the help desk is typed in the password box, on devices where the console allows it. The second step is still asked. The agent needs no setting for it.

A refusal says `Sign-in refused`, or `Sign-in is not possible right now. Try again in a minute.` The reason is in the tenant's event log only.

### Device settings

- PAP, with Message-Authenticator required where there is a setting for it.
- A timeout of at least 10 seconds for one request. The timeout and the retries together must last at least 12 seconds.
- For approvals, support for RADIUS challenges, and enough time for the person to use the phone.

## What the tenant may hand to a device

An Access-Accept can carry attributes that the console's rules set for the person. Some of them give the session more rights. For those, the console is not enough: this host's RADIUS config must permit them too, so someone who takes over the console cannot move themselves into an administrators' VLAN.

| Attribute | Needs in `returned_attributes` |
| --- | --- |
| `Class`, `Filter-Id`, `Session-Timeout`, `Idle-Timeout` | nothing |
| VLAN (`Tunnel-Type`, `Tunnel-Medium-Type`, `Tunnel-Private-Group-ID`) | `"vlan": true` |
| `Service-Type` (login, framed, administrative, NAS prompt) | `"service_type": true` |
| Vendor-specific attributes | the vendor's IANA enterprise number in `"vendor_ids"` |

```json
{
  "bind_address": "192.0.2.10",
  "issuer": "https://tenant.example.com",
  "connector_id": "conn_...",
  "returned_attributes": {
    "vlan": true,
    "service_type": false,
    "vendor_ids": [12356]
  }
}
```

Everything is off by default. Permit only what your rules use, keep the file writable by administrators only, and restart the agent after a change. `sigilen-agentd config show --radius-config <path>` and `sigilen-agentd status` (line `radius grant`) show what is permitted. If several agent hosts serve one connector, give them the same setting.

The agent tells the tenant what it permits with every request, and the tenant refuses a sign-in whose rule needs more. If a decision still carries an attribute that is not permitted, or that this agent does not know, **the device gets no answer**: an Access-Accept without it could give more access than was meant. The log then has a `radius_decision` event with the reason `attribute_not_permitted` or `bad_attributes`, never the value.

Never returned, whatever the config says: attributes that RADIUS encrypts with MD5 (`Tunnel-Password`, the MPPE keys) and every attribute of vendor 311 (Microsoft). A device that needs MPPE keys, for example for PPTP or 802.1X Wi-Fi, cannot use this interface.

## Try it

```sh
sigilen-agentd radius test --device <device-id> --user <name> --radius-config <path>
```

This is a real sign-in. It prints each outcome, and for a challenge the `message:` that the person would see, then asks for the answer; press Enter for an empty one. In a script, `--password-file - --code-file -` reads the password and then one line for each challenge from standard input.

## When a device gets no answer

1. `sigilen-agentd status`: `radius` must say `ok`. A `radius device` line names each listed device that is not served and why; `radius calls` counts requests without an answer and dropped packets by reason.
2. `sigilen-agentd doctor --radius-config <path>`: checks the config, the address, the secrets, the tenant's keys and, when the agent runs, its device list.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `no_local_secret` | This host has no shared secret for the device. | `radius client add <device-id>`, then enter the secret in the device and the fingerprint in the console. |
| `fingerprint_mismatch` | The console has another fingerprint than this host's secret. | Compare with `radius client list`. |
| `secret_unreadable` | The secret file is damaged or others can read it. | See the `file_access` checks of `doctor`. |
| `disabled` | The device is off in the console. | Turn it on there. |
| `bad_request`, `wire_mismatch` | The tenant does not speak this agent's wire format. | The tenant must be updated first. |
| `not_enabled` | Network login is off for the tenant. | Turn it on in the console. |
| `attribute_not_permitted` | The decision carried an attribute that this host does not permit. | Change `returned_attributes` or the rule. |
| `bad_attributes`, `bad_challenge`, `bad_reply` | The decision had a part that this agent does not know. | Update the agent. |
| `answer_too_large` | The answer, with the Proxy-State it must repeat, exceeds a RADIUS packet. | Return fewer attributes. |

The agent also reports to Sigilen whether the interface serves (`radius_not_serving`), how many devices are listed and served, and, to your tenant, the reason code for each listed device that this host does not serve.

# LDAP for older applications: operator's guide

The LDAP interface is a preview. It lets an application that can only sign people in over LDAP use your Sigilen tenant as its directory. The application connects to the agent over LDAPS, the agent asks the tenant over HTTPS, and the tenant decides. The agent holds no copy of the directory, stores no password and remembers no earlier answer: when the tenant cannot be reached, every bind and search is refused.

This is the opposite direction of the directory bridge, which lets Sigilen ask *your* directory.

## Before you start

- **The tenant is updated first.** This agent speaks network login wire format 1.2, for RADIUS too, and does not fall back. Against an older tenant it serves nothing, and `status` shows `bad_request` or `wire_mismatch` on the `ldap list` (or `radius list`) line.
- Turn on network login and its LDAP switch for the tenant, and add the application in the console with the addresses it connects from. The console shows the application's base DN and the service account's secret.
- Choose a host name for the interface, for example `ldap.corp.example.com`, and a certificate for that name.

## Set it up

```json
{
  "bind_address": "192.0.2.10",
  "issuer": "https://tenant.example.com",
  "connector_id": "conn_...",
  "tls": {
    "certificate_file": "/etc/sigilen-agentd/ldap.crt",
    "key_file": "/etc/sigilen-agentd/ldap.key"
  }
}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `bind_address` | required | The IP address of this host that the applications use. `0.0.0.0` and `::` are refused unless `allow_all_interfaces` is `true`. |
| `port` | `636` | TCP port. |
| `allow_all_interfaces` | `false` | Permits listening on every interface. |
| `issuer` | required | Your tenant's issuer URL (`https`). |
| `connector_id` | required | The enrolled connector's id; anything else stops `run`. |
| `tls.certificate_file`, `tls.key_file` | required | PEM files: the certificate with its chain, and its private key. |
| `max_connections` | `256` | Open connections. It can only be lowered. |
| `rate_per_minute` | `200` | Binds and calls to the tenant for searches, together, per minute for each application (at most 6000). A minute's worth may come at once. More are answered `busy (51)`. The tenant also limits the whole connector, to 600 binds and 1,200 search calls a minute, and each person to 30 binds a minute at one application. Raise the value only for an application that needs it: from 300 on, one application can use up the connector's binds, and the others are then refused. |

The file holds no secret. Keep it writable by administrators only. Pass it with `run --ldap-config <path>` or `SIGILEN_LDAP_CONFIG`, then run `sigilen-agentd doctor --ldap-config <path>`.

**Firewall.** The agent closes a connection from an address that no enabled application lists, before the TLS handshake. The port still looks open to a scanner, so also allow it in the host's firewall from the applications only.

**Port 636 on Linux.** A port below 1024 needs a privilege that the packaged service does not have. Either set a `port` above 1023, or add only that privilege with `sudo systemctl edit sigilen-agentd`:

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

## The certificate

Use a certificate of your own CA, or a public one, that names the host the applications connect to in its subject alternative names. The key file must be readable by the agent's account and by nobody else (mode 0600 on Linux); the agent refuses it otherwise.

- **Renewal needs no restart.** The agent looks at the two files once a minute. It takes a new pair only when the key belongs to the certificate, the certificate is valid now, and the key file is private. Otherwise it keeps the certificate it has and reports `ldap_certificate_reload_failed`. Open connections stay open.
- **Expiry.** From 21 days before the end the agent reports `ldap_certificate_expiring`. When the certificate expires, the interface closes its port and its connections. It opens again by itself when a valid certificate is in place.
- TLS 1.2 is the minimum. The cipher suites are the defaults of the Go standard library. There is no clear-text port and no StartTLS.

For a trial, `sigilen-agentd ldap cert make --name ldap.corp.example.com` makes a P-256 key and a self-signed certificate for 90 days, and prints its SHA-256. It never replaces a file. Run it as the account that runs the agent (with the Linux package, `sudo -u sigilen-agentd`), or that account cannot read the key. `sigilen-agentd ldap cert show` prints the dates and the SHA-256 again.

**The application must check the certificate.** One that does not can be led to a false server, which then receives the passwords. Many applications have a setting such as "trust all certificates"; leave it off, and give the application your CA's certificate, or the self-signed one.

For an application that can present a client certificate, its SHA-256 can be entered in the console. A bind for that application then also needs that certificate. No CA is checked, only that exact certificate.

## Directory layout

Each application has a tree of its own and cannot see that others exist.

```
ou=jenkins,dc=example,dc=com                                   the application
  cn=service,ou=jenkins,dc=example,dc=com                      its service account (bind only)
  ou=people,ou=jenkins,dc=example,dc=com
    uid=alice,ou=people,ou=jenkins,dc=example,dc=com           a person
  ou=groups,ou=jenkins,dc=example,dc=com
    cn=jenkins-admins,ou=groups,ou=jenkins,dc=example,dc=com   a group
```

| Entry | `objectClass` | Attributes |
| --- | --- | --- |
| Application, `ou=people`, `ou=groups` | `top`, `organizationalUnit` | `ou` |
| Person | `top`, `person`, `organizationalPerson`, `inetOrgPerson` | `uid`, `cn`, `sn`, `givenName`, `displayName`, `mail`, `memberOf`, `entryUUID` |
| Group | `top`, `groupOfNames` | `cn`, `description`, `member`, `entryUUID` |

The application sees only the people assigned to it and the groups exposed to it. `memberOf` comes with `*`, with `+` or by name; `entryUUID` with `+` or by name. The console can switch attributes off. No attribute holds a password.

Typical settings in the application:

| Setting | Value |
| --- | --- |
| Server | `ldaps://ldap.corp.example.com:636` |
| Bind DN | `cn=service,ou=jenkins,dc=example,dc=com` |
| User search base, filter | `ou=people,ou=jenkins,dc=example,dc=com`, `(uid={0})` |
| Group search base, filter | `ou=groups,ou=jenkins,dc=example,dc=com`, `(member={0})` |
| Or a user DN template | `uid={0},ou=people,ou=jenkins,dc=example,dc=com` |

What people type as their password is set for each application in the console: an app password (the default), their password with a code from their authenticator app after a comma (`password,123456`), or their password alone. LDAP has no prompt, so an approval on the phone is not possible. A code works once: with the second method, an application that binds again with the stored password fails.

## What it answers

| Request | Answer |
| --- | --- |
| Simple bind with a DN in the application's tree and a password | `success (0)` or `invalidCredentials (49)` |
| Bind with a malformed DN, or one outside the tree | `invalidCredentials (49)` |
| Bind without a name and password (anonymous) | `inappropriateAuthentication (48)` |
| Bind with a name and an empty password | `unwillingToPerform (53)` |
| SASL bind | `authMethodNotSupported (7)` |
| Bind with LDAP version 2 | `protocolError (2)` |
| Bind or search while the tenant gives no verified answer | `unavailable (52)` |
| Bind or search above a rate limit | `busy (51)` |
| Search of the root DSE (base `""`, scope `base`), also before a bind | `success (0)` |
| Any other search before a bind | `insufficientAccessRights (50)` |
| Search as the service account | `success (0)`, or `timeLimitExceeded (3)`, `sizeLimitExceeded (4)`, `adminLimitExceeded (11)` |
| A person reading their own entry, scope `base` | `success (0)` |
| A person searching anything else | `insufficientAccessRights (50)` |
| Search outside the application's tree | `noSuchObject (32)` |
| Unsupported filter | `unwillingToPerform (53)` |
| Paged results control | supported |
| Another control marked critical | `unavailableCriticalExtension (12)` |
| "Who am I" | the bound DN; `insufficientAccessRights (50)` before a bind |
| StartTLS | `operationsError (1)`: TLS is already on |
| Password change, add, modify, delete, rename, compare | `unwillingToPerform (53)` |
| Another extended request | `protocolError (2)` |
| A message that is not valid LDAP, or too large | the connection is closed with `protocolError (2)` |

Filters may use `(attr=value)`, `(attr=*)`, `(attr=start*)`, `&`, `|` and `!`. An unknown attribute matches nothing and gives no error, so `(|(uid=x)(sAMAccountName=x))` works. `(attr=*middle*)`, `>=`, `<=`, `~=` and extensible matches are refused.

| Limit | Value |
| --- | --- |
| Entries without paging, and page size | 500 |
| The application's own size limit | counts for all pages of a paged search together; when more entries remain, the search ends with `sizeLimitExceeded (4)` |
| Time for one search or page | 10 s, or the application's lower limit |
| Members in one group entry | 2,000. A larger group is refused with `adminLimitExceeded (11)` when `member` is asked for, and never cut short: an application could remove the missing people. Use `memberOf` instead. |
| Filter | 32 terms, 6 levels, 256 bytes for each value |
| Request | 64 KiB |
| Connections from one address | 32 |
| Connection without a successful bind | closed after 30 seconds, whatever it sends; after a failed bind on a connection that was bound, 30 seconds from then |
| Idle connection, bound | closed after 30 minutes |

## Try it

```sh
sigilen-agentd ldap test --ldap-config <path> --dn "cn=service,ou=jenkins,dc=example,dc=com"
```

It binds at the running agent as the application would, reads one entry, and prints both results. This is a real sign-in: a wrong password counts. The agent answers only when this host's own address is one of the application's source addresses in the console.

For an application with a client certificate in the console, add `--client-certificate-file <path> --client-key-file <path>`. The key file must be private to its owner; the command refuses it otherwise.

From the application's host, with the OpenLDAP tools (the password in a file without a line break at the end):

```sh
export LDAPTLS_CACERT=/path/to/your-ca.crt
ldapwhoami -H ldaps://ldap.corp.example.com -x -D "cn=service,ou=jenkins,dc=example,dc=com" -y ./secret
ldapsearch -H ldaps://ldap.corp.example.com -x -D "cn=service,ou=jenkins,dc=example,dc=com" -y ./secret \
  -b "ou=people,ou=jenkins,dc=example,dc=com" -E pr=100/noprompt "(uid=alice)" cn mail memberOf
```

These tools replace `localhost` with the host's own name before they check the certificate. Use the name in the certificate.

## When an application cannot sign in

1. `sigilen-agentd status`: the `ldap` line must say `ok`. An `ldap app` line names each listed application that is not served and why; `ldap calls` counts binds and searches by result code, and refused connections by reason.
2. `sigilen-agentd doctor --ldap-config <path>`: checks the config, the address, the certificate, the tenant's keys and, when the agent runs, its list of applications.

| Seen in `status` or the log | Meaning | What to do |
| --- | --- | --- |
| `source_not_listed` | The connection came from an address that no enabled application lists. | Add the address in the console. Behind address translation, it is the translated one. |
| `no_application_list`, `stale_application_list` | The tenant has not confirmed the list, or not for 10 minutes. | Check HTTPS to the tenant issuer, and the `ldap list` line. |
| `too_many_connections` | More than `max_connections`, or more than 32 from one address. | Check the application's connection pool. |
| `handshake_failed` | TLS failed: most often the application does not trust the certificate, or knows no TLS 1.2. | Give the application the CA's certificate, and check the host name. |
| No refused connection, and no bind counted either | The application may still not trust the certificate. Some TLS libraries (GnuTLS, which the OpenLDAP tools of Debian and Ubuntu use) finish the handshake, check the certificate only then, and close the connection without a word. The agent cannot tell that from a client that had nothing to ask, so `handshake_failed` does not count it. | As for `handshake_failed`. The application's own log or `ldapwhoami -d 1` names the TLS error. |
| `disabled` | The application is off in the console. | Turn it on there. |
| `no_source_address` | The application lists no address. | Add one in the console. |
| `invalid` | Its settings cannot be used, for example a base DN that another application has too. | Correct them in the console. |
| `certificate_unreadable`, `key_unreadable` | The file is missing, not readable by the agent's account, or not PEM. | Correct the file. |
| `key_file_access` | Others can read the key file. | Restrict it to the agent's account. If others may have read it, use a new key. |
| `certificate_key_mismatch` | The key does not belong to the certificate. | Put the matching pair in place. |
| `certificate_expired`, `certificate_not_yet_valid` | The certificate is not valid now. | Renew it, and check the host's clock. |
| `not_enabled` | Network login or its LDAP switch is off for the tenant. | Turn it on in the console. |
| `bad_request`, `wire_mismatch` | The tenant does not speak this agent's wire format. | The tenant must be updated first. |

For a refused bind the application gets `invalidCredentials (49)` whatever the cause. The reason is in the tenant's event log only.

The agent logs one `ldap_bind` or `ldap_search` event for each request, with the application's id, the result code, the duration and counts. It never logs a DN, a user name, a filter, an attribute value, a password or a client address. The older application may well log DNs, and with them user names, itself.
