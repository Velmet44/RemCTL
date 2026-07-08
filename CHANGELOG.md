# Changelog

## 0.1.1

- **Easy-mode setup.** `remctl node start` runs a first-run wizard (node name,
  allow-admin, acceptance mode) then starts the agent. `remctl node setup`
  re-runs the wizard.
- **Name-based discovery & connect.** `remctl ctl scan` lists nodes by friendly
  name; `remctl ctl connect <name>` pairs a node and makes it the active node.
- **Acceptance modes.** Node config gains `acceptance_mode` (`auto` / `ask` /
  `ask-new`, default `ask-new`) and `default_tier`. `ask`/`ask-new` prompt on
  the node terminal; `auto` trusts any controller. Headless service mode denies
  prompt-required connections and logs them.
- **Actions group.** `remctl ctl actions list` + `remctl ctl actions <action>`
  (`lock`, `shutdown`, `restart`, `sleep`, `logout`, `closefocused`, `cancel`,
  `status`, `screenshot`, `push`, `pull`, `exec`). `remctl ctl shell "<cmd>"`
  aliases `actions exec`. All default to the active node, override with `--node`.
- **Paired-node management.** `remctl ctl nodes` (lists + active marker),
  `remctl ctl forget <name>`.
- Beacons now carry the node `name`; the controller stores an active node in
  `ctl_config.json`.
- Docs: README quick-start rewritten for easy mode; `docs/SECURITY.md` documents
  acceptance modes and the `auto` tradeoff.

## 0.1.0

- Initial release
- Core crypto: Ed25519 identity keys, X25519 ECDH handshake, AES-256-GCM transport encryption
- Wire protocol: pydantic-based message schemas, length-prefixed framing, replay protection
- LAN discovery: UDP broadcast beacon + peer table
- Node daemon: async TCP server, command dispatch, audit logging, rate limiting
- CLI client: all commands (lock, shutdown, restart, sleep, logout, closefocused,
  exec, screenshot, push, pull, status, cancel)
- Two-way pairing: both node and controller must explicitly trust each other
- Permission tiers: observe, standard, full
- Platform support: Windows (first-class), Linux (second-class), macOS (stub)
- Service installation: Windows service (pywin32), Linux systemd unit
