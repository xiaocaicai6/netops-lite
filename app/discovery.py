"""网段扫描发现：TCP 探测 22/23/80/443 + SSH banner 厂商识别。

演示网段：网段覆盖演示设备 IP 且台账中存在对应 mock 设备时，
把演示设备作为候选返回（is_demo=True），与真实探测结果合并去重；
演示 IP 不做真实 TCP 探测（banner 注明演示，避免误报）。
"""
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import db
from .devices.templates import VENDORS

PROBE_PORTS = (22, 23, 80, 443)
MAX_HOSTS = 1024

_BANNER_VENDOR_HINTS = (
    ("huawei", "huawei"),
    ("h3c", "h3c"),
    ("comware", "h3c"),
    ("ruijie", "ruijie"),
    ("cisco", "cisco"),
)


def _guess_vendor(banner: str) -> str:
    low = (banner or "").lower()
    for hint, vendor in _BANNER_VENDOR_HINTS:
        if hint in low:
            return vendor
    return "unknown"


def _vendor_label(vendor: str) -> str:
    if vendor in VENDORS:
        return VENDORS[vendor]["label"]
    return "未知"


def _probe_port(ip: str, port: int, timeout: float):
    """探测单个端口，返回 (是否开放, SSH banner)。"""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = ""
            if port == 22:
                sock.settimeout(timeout)
                try:
                    data = sock.recv(256)
                    banner = data.decode("utf-8", errors="ignore").strip()
                except OSError:
                    banner = ""
            return True, banner
    except OSError:
        return False, ""


def _probe_host(ip: str, timeout: float) -> dict | None:
    open_ports = []
    banner = ""
    for port in PROBE_PORTS:
        is_open, port_banner = _probe_port(ip, port, timeout)
        if is_open:
            open_ports.append(port)
            if port_banner:
                banner = port_banner
    if not open_ports:
        return None
    vendor = _guess_vendor(banner)
    return {"ip": ip, "name": "", "open_ports": open_ports, "banner": banner,
            "vendor_guess": vendor, "vendor_label": _vendor_label(vendor),
            "is_demo": False}


def _demo_candidates(network) -> list[dict]:
    """台账中 IP 落在网段内的演示（mock）设备候选。"""
    try:
        rows = db.query("SELECT name, vendor, ip FROM devices WHERE is_mock=1")
    except Exception:  # noqa: BLE001 - 库未初始化时无演示候选
        return []
    candidates = []
    for row in rows:
        try:
            ip = ipaddress.ip_address(row["ip"])
        except ValueError:
            continue
        if ip in network:
            candidates.append({
                "ip": row["ip"], "name": row["name"], "open_ports": [22],
                "banner": f"演示设备：{row['name']}（模拟数据，未真实探测）",
                "vendor_guess": row["vendor"],
                "vendor_label": _vendor_label(row["vendor"]),
                "is_demo": True,
            })
    return candidates


def scan_subnet(subnet: str, timeout: float = 0.6) -> dict:
    """扫描网段，返回 {subnet, candidates, scanned, message}。

    candidates 每项：{ip, name, open_ports, banner, vendor_guess,
    vendor_label, is_demo}。主机数上限 1024，超限/网段非法抛
    ValueError（中文说明）。
    """
    if timeout is None or float(timeout) <= 0:
        raise ValueError("探测超时必须大于 0 秒")
    timeout = float(timeout)
    text = str(subnet or "").strip()
    if not text:
        raise ValueError("请填写要扫描的网段，如 192.168.1.0/24")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"网段格式不正确：{text}（示例 192.168.1.0/24）") from None
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("暂只支持 IPv4 网段扫描")
    if network.prefixlen <= 30:
        host_count = network.num_addresses - 2
    else:
        host_count = network.num_addresses
    if host_count > MAX_HOSTS:
        raise ValueError(
            f"网段过大：共 {host_count} 台主机，单次扫描上限 {MAX_HOSTS} 台，"
            "请缩小网段（如 /24）")
    if network.prefixlen <= 30:
        hosts = [str(ip) for ip in network.hosts()]
    else:
        hosts = [str(ip) for ip in network]

    demo = _demo_candidates(network)
    demo_ips = {c["ip"] for c in demo}
    real_hosts = [ip for ip in hosts if ip not in demo_ips]

    found: dict[str, dict] = {c["ip"]: c for c in demo}
    if real_hosts:
        with ThreadPoolExecutor(max_workers=min(128, len(real_hosts))) as pool:
            futures = {pool.submit(_probe_host, ip, timeout): ip for ip in real_hosts}
            for fut in as_completed(futures):
                try:
                    candidate = fut.result()
                except Exception:  # noqa: BLE001 - 单主机探测异常不中断扫描
                    candidate = None
                if candidate and candidate["ip"] not in found:
                    found[candidate["ip"]] = candidate
    candidates = sorted(found.values(),
                        key=lambda c: int(ipaddress.ip_address(c["ip"])))
    message = (f"扫描完成：共探测 {host_count} 台主机，"
               f"发现 {len(candidates)} 台候选设备")
    if demo:
        message += f"（其中演示设备 {len(demo)} 台）"
    return {"subnet": str(network), "candidates": candidates,
            "scanned": host_count, "message": message}
