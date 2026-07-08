# Security Model

## Overview

`remctl` implements a defense-in-depth security model for LAN-based remote PC
administration. Every communication channel is authenticated, encrypted, and
protected against replay attacks.

## Identity

- Each `remctl` instance (both node and controller) generates an Ed25519 keypair
  on first run, stored in `~/.remctl/identity.key` (private key) and
  `~/.remctl/identity.pub` (public key).
- A node or controller's **identity** is the SHA-256 fingerprint of its Ed25519
  public key, displayed as a colon-separated hex string (SSH-fingerprint style).
- Private keys are stored with restrictive permissions (`chmod 600` on Linux,
  equivalent ACL restriction on Windows).

## Pairing (Trust-On-First-Use)

- **Two-way trust is required.** Both the node and the controller must explicitly
   trust each other. There is **no auto-trust by default** — but the node can be
   configured to auto-accept (see Acceptance Modes below). The `remctl node setup`
   wizard lets you choose this explicitly; the default is `ask-new`.
- **Easy mode (`remctl ctl connect <name>`):** the controller discovers the node
  by name, performs the handshake, and the node applies its acceptance mode:
  - `auto` — trust any controller that connects (adds it to the allowlist).
  - `ask` — prompt the operator on the node terminal for **every** connection.
  - `ask-new` *(default)* — prompt only the first time a controller connects.
  On approval the node sends an encrypted `paired` signal; on rejection it sends
  `rejected` and closes. The controller saves the node and marks it active.
- **Manual two-way flow (`remctl ctl pair` + `remctl node trust-controller`):**
  1. The controller opens a direct TCP connection to the node.
  2. The node sends its public key over this direct connection (never over
     broadcast).
  3. The controller computes the fingerprint and displays it for visual
     confirmation (mimicking SSH's `known_hosts` behavior).
  4. Only after the user types `yes` is the node's public key saved.
  5. For the node to trust the controller, the user runs
     `remctl node trust-controller <pubkey-file>` on the node.

### Acceptance Modes (trust tradeoff)

| Mode | Behavior | Safe on shared LAN? |
|------|----------|---------------------|
| `ask-new` (default) | Prompt only for unknown controllers | Yes — operator confirms new devices |
| `ask` | Prompt on every connection | Yes — most control |
| `auto` | Trust any controller immediately | **No** — any LAN device can connect |

> With `auto` **plus** admin enabled (`default_tier=full`), any device on the LAN
> can gain full `exec` access. Only use `auto` on a network you fully trust, or
> keep the default tier at `standard`. When running as a Windows service /
> systemd unit (no terminal), `ask`/`ask-new` fall back to **deny + log** — use
> `auto` or `trust-controller` for headless deployments.

## Wire Protocol Security

### Session Key Exchange (Forward Secrecy)

1. Each connection performs an X25519 ECDH handshake.
2. Both sides generate ephemeral X25519 keypairs per connection.
3. Each handshake message is signed with the long-term Ed25519 identity key.
4. The shared secret is derived via HKDF-SHA256, incorporating:
   - The X25519 ECDH shared secret
   - The peer's long-term public key
5. This provides **forward secrecy**: compromising the long-term keys does not
   compromise past session keys.

### Transport Encryption

- All post-handshake traffic is encrypted with **AES-256-GCM** (authenticated
  encryption).
- Frame format: `[4-byte big-endian length][12-byte nonce][ciphertext]`
- Each frame uses a random nonce (never reused).

### Replay Protection

- Every command message includes a **monotonically increasing sequence number**
  and a **timestamp**.
- The receiver rejects:
  - Messages with a timestamp more than **30 seconds** from the current time.
  - Messages with a sequence number that has already been processed.
- Sequence numbers are tracked per-connection.

### Network Binding

- By default, the node daemon binds to `0.0.0.0` (all interfaces). This is
  suitable for trusted LAN environments.
- Users can restrict binding to a specific interface via the `--bind` option
  or `node_config.json`.
- **Port forwarding or WAN exposure is explicitly out of scope.** `remctl` is
  not designed or tested for Internet-facing use, and the documentation does
  not include instructions for exposing it beyond the LAN.

## Authorization

### Controller Allowlist

- The node maintains an allowlist of trusted controller public keys in
  `~/.remctl/known_controllers.json`.
- Any connection whose identity is not in this list is rejected and logged.

### Permission Tiers

Each trusted controller is assigned a permission tier (configured in
`~/.remctl/node_config.json`):

| Tier       | Permissions                                       |
|------------|---------------------------------------------------|
| `observe`  | `status`, `screenshot` only                       |
| `standard` | All simple commands + file push/pull, no `exec`   |
| `full`     | Everything, including arbitrary shell `exec`      |

- The default tier for newly-paired controllers is **`standard`**, not `full`.
- In easy mode the default tier is the node's `default_tier` (set by the setup
  wizard's "allow admin" question — `standard` or `full`).
- Upgrading to `full` requires explicit configuration by the node operator.

## Rate Limiting / Lockout

- Failed handshake/auth attempts are tracked per source IP address.
- After **5 failures within 60 seconds**, the source IP is temporarily banned
  for **5 minutes**.
- Rate limiting is in-memory only (not persistent across restarts).

## Audit Logging

- Every received command is recorded in `~/.remctl/audit.log` as a JSON line.
- Each log entry includes: timestamp, source fingerprint, command name,
  arguments (unredacted), outcome (accepted/rejected/error), and exit code
  where applicable.
- Log rotation is size-based (default: 10MB per file, keep 5 backups) using
  `RotatingFileHandler`.

## Threat Model

### What `remctl` protects against:

| Threat | Mitigation |
|--------|-----------|
| Unauthenticated LAN actor sending commands | Ed25519 identity verification; controller allowlist |
| Passive eavesdropping on the wire | AES-256-GCM encryption of all traffic |
| Active man-in-the-middle | X25519 ECDH signed with long-term identity keys |
| Replay of captured commands | Per-message sequence numbers + timestamp window |
| Brute-force connection attempts | Per-IP rate limiting with temporary ban |
| Unauthorized `exec` on a partially trusted controller | Permission tiers (default `standard`) |
| Controller key compromise (past sessions) | Forward secrecy via ephemeral X25519 keys |
| Rogue LAN device (with `ask`/`ask-new` mode) | Operator must explicitly approve on the node terminal |

### What `remctl` does NOT protect against:

| Non-goal | Reason |
|----------|--------|
| A fully compromised endpoint | Any machine where the node daemon runs with root/admin access can be controlled; if an attacker has root/Administrator, all bets are off |
| Physical access to the machine | Physical access enables bypassing all software security measures |
| A compromised controller machine | If a trusted controller machine is compromised, the attacker inherits that controller's permissions |
| WAN/Internet threats | `remctl` is explicitly designed for LAN use only |
| DoS attacks | While rate limiting mitigates casual DoS, a determined LAN attacker can still flood the network |
| Malicious `exec` payloads | `exec` runs arbitrary shell commands; the node operator should only grant `full` tier to highly trusted controllers |
| `auto` acceptance mode on an untrusted LAN | With `auto` enabled, any LAN device can pair and (if `default_tier=full`) run `exec`. Only enable `auto` on a network you fully trust |

## Security Recommendations for Users

1. **Keep your identity keys safe.** The `~/.remctl/identity.key` file grants
   full access to all nodes that trust it. Back it up securely, or generate a
   new keypair if compromised.
2. **Use the `observe` tier** for controllers that only need to check status.
3. **Grant `full` tier sparingly** — only to controllers that genuinely need
   shell access.
4. **Review the audit log** periodically at `~/.remctl/audit.log`.
5. **Bind to a specific interface** if your machine has multiple network
   interfaces and you only want `remctl` accessible on one of them.
