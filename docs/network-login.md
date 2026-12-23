# Network login over RADIUS: operator's guide

For the administrator of the host that runs `sigilen-agentd`. The RADIUS interface is a preview. Its config keys, commands and setup steps are in the [README](../README.md#radius-preview); this guide covers what people see, what a device may be given, and what to check when a sign-in does not work.

## Update the tenant first

This agent speaks network login wire format 1.1 and does not fall back to 1.0. **Against a tenant that knows only 1.0 it answers no device.** `sigilen-agentd status` then shows `bad_request` or `wire_mismatch` on the `radius list` line, and the reason `radius_not_serving`. The other direction works: an updated tenant still answers older agents, but refuses sign-ins that need something new (a push approval, a VLAN, `Service-Type`, vendor attributes).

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
