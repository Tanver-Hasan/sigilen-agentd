# Security policy

`sigilen-agentd` runs inside customer networks and can hold a connector transport credential and a directory service account. Please report security problems privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository: open the **Security** tab and choose **Report a vulnerability**.

Please do not open a public issue for a suspected vulnerability.

Include, where you can:

- the version (`sigilen-agentd version`) and platform;
- what an attacker needs (network position, credentials) and what they gain;
- steps or a proof of concept.

## Supported versions

Until 1.0, only the latest release receives fixes.

## Scope

In scope: this repository's code, its container image and its release binaries.

In scope as well: the third-party components bundled with the agent (see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)). Report problems in them here too; we coordinate with their maintainers. Out of scope here: the Sigilen service (report through Sigilen support).

## Protecting the agent's files

The agent keeps its secrets (transport credential and agent credential in the state file, the bridge's password-encryption key `bridge-hpke.key`, the account reference key `bridge-account-ref.key`, the network login key `netauth-interface.key`, the RADIUS shared secrets in `radius-clients`, and the local `status.token` and `console.token`) in files that only the agent's account and administrators can read: mode 0600 on Linux, and on Windows a protected access list for SYSTEM, Administrators and the agent's account, set when each file is created. It refuses to load a state file or key that anyone else can read or change. Run `sigilen-agentd doctor` to check them and the bind password file you provide; it prints the command that fixes any of them. If one of these files was readable by others, also rotate the key (`sigilen-agentd bridge key rotate`) or re-enroll. See [THREAT-MODEL.md](THREAT-MODEL.md) T14.

## The RADIUS interface

The RADIUS interface (preview) is off by default. It is one of the agent's two listeners that are not limited to loopback addresses (the other is the LDAP interface), and the only part that uses MD5, because the RADIUS protocol does (RFC 2865 and RFC 3579). Both exceptions are recorded decisions of 23 December 2026. MD5 protects the path between a network device and the agent only as far as the shared secret is random and that path is trusted, so keep it on a management network. Sign-in decisions never rest on MD5 alone: they are made by the tenant, signed with ES256, and verified for exactly the request that was sent. See [THREAT-MODEL.md](THREAT-MODEL.md) T17.

## The LDAP interface

The LDAP interface (preview) is off by default. It listens on the one customer-network address that its config names (recorded decision of 23 December 2026) and speaks LDAP over TLS only, version 1.2 or later, with the cipher suites the Go standard library chooses. A connection from an address that your tenant does not list for an enabled application is closed before the TLS handshake. Sign-ins and searches are answered by the tenant, signed with ES256, and verified for exactly the request that was sent; the agent keeps no copy of the directory and no earlier answer. Applications must check the agent's certificate, or a false server could receive passwords. The certificate's private key stays on the host in a file that only the agent's account may read. A certificate made by `ldap cert make` is for trials. See [THREAT-MODEL.md](THREAT-MODEL.md) T18.

## Verifying what you run

Every release is signed with cosign keyless signing by this repository's release workflow. The README shows the commands to verify the image and the binaries before you install them.
