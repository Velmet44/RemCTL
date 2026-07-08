from __future__ import annotations

import json

from pydantic import BaseModel, Field

from remctl.crypto import KEY_DIR

CONFIG_DIR = KEY_DIR
NODE_CONFIG_FILE = CONFIG_DIR / "node_config.json"
KNOWN_NODES_FILE = CONFIG_DIR / "known_nodes.json"
KNOWN_CONTROLLERS_FILE = CONFIG_DIR / "known_controllers.json"
CTL_CONFIG_FILE = CONFIG_DIR / "ctl_config.json"


PermissionTier = str | None  # "observe", "standard", "full"


class KnownPeer(BaseModel):
    fingerprint: str
    pubkey_hex: str
    hostname: str = ""
    address: str = ""
    port: int = 0
    tier: str = "standard"
    name: str = ""

    @property
    def display_name(self) -> str:
        return self.name or self.hostname


class NodeConfig(BaseModel):
    node_name: str = ""
    bind_address: str = "0.0.0.0"
    port: int = 8765
    discovery_port: int = 8766
    acceptance_mode: str = "ask-new"  # "auto", "ask", "ask-new"
    default_tier: str = "standard"  # tier granted to newly accepted controllers
    controllers: list[str] = Field(default_factory=list)
    controller_tiers: dict[str, str] = Field(default_factory=dict)
    audit_max_bytes: int = 10 * 1024 * 1024
    audit_backup_count: int = 5


class CtlConfig(BaseModel):
    active_node: str = ""  # node name or fingerprint of the active/connected node


def _ensure_config_dir() -> None:
    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def load_node_config() -> NodeConfig:
    _ensure_config_dir()
    if NODE_CONFIG_FILE.exists():
        data = json.loads(NODE_CONFIG_FILE.read_text())
        return NodeConfig(**data)
    cfg = NodeConfig()
    save_node_config(cfg)
    return cfg


def save_node_config(cfg: NodeConfig) -> None:
    _ensure_config_dir()
    NODE_CONFIG_FILE.write_text(cfg.model_dump_json(indent=2))


def load_known_nodes() -> dict[str, KnownPeer]:
    if KNOWN_NODES_FILE.exists():
        data = json.loads(KNOWN_NODES_FILE.read_text())
        return {k: KnownPeer(**v) for k, v in data.items()}
    return {}


def save_known_nodes(nodes: dict[str, KnownPeer]) -> None:
    _ensure_config_dir()
    data = {k: v.model_dump() for k, v in nodes.items()}
    KNOWN_NODES_FILE.write_text(json.dumps(data, indent=2))


def load_known_controllers() -> dict[str, KnownPeer]:
    if KNOWN_CONTROLLERS_FILE.exists():
        data = json.loads(KNOWN_CONTROLLERS_FILE.read_text())
        return {k: KnownPeer(**v) for k, v in data.items()}
    return {}


def save_known_controllers(controllers: dict[str, KnownPeer]) -> None:
    _ensure_config_dir()
    data = {k: v.model_dump() for k, v in controllers.items()}
    KNOWN_CONTROLLERS_FILE.write_text(json.dumps(data, indent=2))


def load_ctl_config() -> CtlConfig:
    _ensure_config_dir()
    if CTL_CONFIG_FILE.exists():
        data = json.loads(CTL_CONFIG_FILE.read_text())
        return CtlConfig(**data)
    cfg = CtlConfig()
    save_ctl_config(cfg)
    return cfg


def save_ctl_config(cfg: CtlConfig) -> None:
    _ensure_config_dir()
    CTL_CONFIG_FILE.write_text(cfg.model_dump_json(indent=2))


def get_controller_tier(fingerprint: str) -> str:
    cfg = load_node_config()
    return cfg.controller_tiers.get(fingerprint, cfg.default_tier)
