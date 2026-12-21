"""SSH 主机密钥固定（TOFU）：首次连接记录指纹，之后变更即拒绝。

背景：netmiko 默认 ssh_strict=False，会接受任何主机密钥（AutoAddPolicy）。
在管理网里若有人 ARP 欺骗冒充设备，设备账号密码会直接发给假设备，
配置下发也会落到假设备上。

策略（不给首跑添手工步骤）：
- 登录前先单独做一次不带认证的密钥交换，拿到设备主机密钥；
  这一步不发送任何账号密码。
- 首次见到该 IP:端口：把密钥写入 data/known_hosts 并返回指纹。
- 之后每次连接先比对：一致才继续登录；不一致直接拒绝，
  并在报错里给出新旧指纹。设备更换/重装确认无误后，
  删掉 data/known_hosts 里对应行即可重新记录。
- 正式登录走 netmiko 的 ssh_strict + alt_host_keys，
  用同一份 known_hosts 再校验一次（双保险）。
"""
import base64
import hashlib
import socket
import threading
from pathlib import Path

from ..db import DATA_DIR

_lock = threading.Lock()


class HostKeyChangedError(Exception):
    """主机密钥与已记录的不一致（设备更换/重装，或中间人冒充）。"""

    def __init__(self, host: str, port: int, old_fp: str, new_fp: str):
        self.host, self.port = host, port
        self.old_fp, self.new_fp = old_fp, new_fp
        super().__init__(
            f"设备 {host}:{port} 的 SSH 主机密钥已变更，已拒绝连接"
            f"（未发送账号密码）。已记录指纹 {old_fp}，本次收到 {new_fp}。"
            "若确认是设备更换或重装，请删除 data/known_hosts 中该设备对应行后重试；"
            "若并非如此，请先排查管理网是否存在冒充设备。"
        )


def known_hosts_path() -> Path:
    return DATA_DIR / "known_hosts"


def fingerprint(key) -> str:
    """OpenSSH 风格 SHA256 指纹：SHA256:<base64>。"""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _entry_name(host: str, port: int) -> str:
    """known_hosts 条目名，与 paramiko 的校验口径一致。"""
    return host if port == 22 else f"[{host}]:{port}"


def fetch_host_key(host: str, port: int, timeout: float = 15):
    """只做密钥交换取主机密钥，不做任何认证（不发送账号密码）。"""
    import paramiko

    sock = socket.create_connection((host, port), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        return transport.get_remote_server_key()
    finally:
        transport.close()


def ensure_pinned(host: str, port: int, timeout: float = 15,
                  fetch=fetch_host_key) -> tuple[str, bool]:
    """校验并按需记录主机密钥，返回 (指纹, 是否首次记录)。

    密钥变更时抛 HostKeyChangedError；连接不上时原样抛底层异常。
    """
    import paramiko

    key = fetch(host, port, timeout)
    name = _entry_name(host, port)
    path = known_hosts_path()
    with _lock:
        host_keys = paramiko.HostKeys()
        if path.exists():
            host_keys.load(str(path))
        existing = host_keys.lookup(name)
        if existing:
            if host_keys.check(name, key):
                return fingerprint(key), False
            old_key = next(iter(existing.values()))
            raise HostKeyChangedError(host, port, fingerprint(old_key),
                                      fingerprint(key))
        host_keys.add(name, key.get_name(), key)
        path.parent.mkdir(parents=True, exist_ok=True)
        host_keys.save(str(path))
        return fingerprint(key), True
