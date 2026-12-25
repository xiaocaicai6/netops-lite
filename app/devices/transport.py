"""采集层传输抽象：SSH（netmiko）、Console 串口（pyserial）与 Mock（演示），同一接口。

上层（巡检/备份/对话工具/配置下发）只依赖 Transport 接口，
演示设备与真设备走完全相同的代码路径。
只读命令走 run_command；配置变更只能走 send_config（下发流程专用，
对话助手与巡检永远拿不到这个通道）。
"""
import re
import threading
import time
from abc import ABC, abstractmethod
from copy import deepcopy

from ..command_policy import (apply_pipe_filters as _apply_pipe_filters,
                              command_timeout, is_pure_navigation,
                              navigation_should_skip,
                              parse_interface_target, parse_ros_command,
                              split_pipe_segments,
                              validate_readonly_command, view_from_prompt)
from . import hostkeys
from .command_errors import classify_device_error
from .mock_data import MOCK_BY_KEY, TRAFFIC_PROFILES
from .mock_syntax import judge_command
from .templates import VENDORS, vendor_commands


class TransportError(Exception):
    pass


def _notify_progress(callback, current, total, command, status):
    if callback is None:
        return
    try:
        callback(current, total, command, status)
    except Exception:  # noqa: BLE001 - 进度回调失败不影响执行
        pass


class Transport(ABC):
    @abstractmethod
    def run_command(self, command: str) -> str:
        """执行一条只读命令，返回原始回显文本。"""

    @abstractmethod
    def send_config(self, lines: list[str]) -> str:
        """下发配置命令序列（变更通道，仅配置下发流程调用），返回回显。"""

    def execute_sequence(self, items: list[dict], progress_callback=None) -> dict:
        """按审批序列逐行执行；具体传输应覆写以做提示符视图校验。

        progress_callback(current, total, command, status) 逐行回调，
        供审批执行进度展示；回调异常不影响执行。
        """
        lines = [deepcopy(item) for item in (items or [])]
        warnings: list[str] = []
        for idx, item in enumerate(lines, start=1):
            item.setdefault("index", idx)
            item["status"] = "pending"
        for pos, item in enumerate(lines):
            command = str(item.get("command") or "")
            _notify_progress(progress_callback, pos + 1, len(lines),
                             command, "running")
            try:
                if item.get("classification") == "readonly":
                    item["output"] = self.run_command(command)
                elif item.get("is_navigation"):
                    item["output"] = ""
                else:
                    item["output"] = self.send_config([command])
                item["status"] = "executed"
            except Exception as exc:  # noqa: BLE001
                if is_pure_navigation(command):
                    item["status"] = "skipped"
                    item["navigation_warning"] = str(exc)
                    warnings.append(
                        f"导航「{command}」未完成（{exc}），"
                        "不影响已生效配置。")
                    continue
                item["status"] = "failed"
                item["error"] = str(exc)
                for rest in lines[pos + 1:]:
                    rest["status"] = "skipped"
                return {"success": False, "lines": lines,
                        "stopped_at": item.get("index"),
                        "warnings": warnings,
                        "cleanup": "", "final_view": {}}
        return {"success": True, "lines": lines, "stopped_at": None,
                "warnings": warnings, "cleanup": "", "final_view": {}}

    def collect(self, vendor: str, items: list[str]) -> dict:
        """按厂商模板批量采集，单项失败不中断整体，错误写入回显。"""
        cmds = vendor_commands(vendor)
        raw = {}
        for item in items:
            cmd = cmds.get(item)
            if not cmd:
                continue
            ok, reason = validate_readonly_command(cmd, vendor)
            if not ok:
                raw[item] = f"[采集失败] 巡检模板命令未通过只读校验：{reason}"
                continue
            try:
                raw[item] = self.run_command(cmd)
            except Exception as e:  # noqa: BLE001 - 单项失败降级
                raw[item] = f"[采集失败] {e}"
        return raw

    def test_connection(self, vendor: str) -> str:
        return self.run_command(vendor_commands(vendor)["version"])

    def close(self):
        """释放连接；所有实现都必须可重复调用。默认无操作，子类按需覆写。"""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


_SSH_COMMAND_ERROR_RE = re.compile(
    r"(?i)(unrecognized command|unknown command|invalid input|ambiguous command"
    r"|incomplete command|%\s*(invalid|error|unknown|ambiguous)"
    r"|error:\s*(unrecognized|invalid|unknown))")


class SSHTransport(Transport):
    def __init__(self, device: dict, password: str):
        self.device = device
        self.password = password
        self._conn = None

    def _connect(self):
        if self._conn is not None:
            return self._conn
        from netmiko import ConnectHandler

        vendor = VENDORS.get(self.device.get("vendor"), VENDORS["unknown"])
        host = self.device["ip"]
        port = int(self.device.get("port") or 22)
        # 登录前先校验主机密钥（首次自动记录指纹，变更即拒绝，
        # 且拒绝发生在发送账号密码之前）；正式登录再严格校验一次。
        try:
            hostkeys.ensure_pinned(host, port)
        except hostkeys.HostKeyChangedError as e:
            raise TransportError(str(e)) from e
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"SSH 连接失败（取主机密钥阶段）：{e}") from e
        try:
            self._conn = ConnectHandler(
                device_type=vendor["netmiko_type"],
                host=host,
                port=port,
                ssh_strict=True,
                alt_host_keys=True,
                alt_key_file=str(hostkeys.known_hosts_path()),
                username=self.device.get("username") or "",
                password=self.password,
                timeout=15,
                banner_timeout=15,
                auth_timeout=15,
            )
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"SSH 连接失败：{e}") from e
        self._synchronize_prompt()
        return self._conn

    def _synchronize_prompt(self) -> None:
        """登录后空回车同步提示符，避免首条命令与横幅/日志粘连。"""
        conn = self._conn
        try:
            conn.find_prompt()
            conn.write_channel("\r\n")
            conn.read_until_prompt(read_timeout=15)
        except Exception as e:  # noqa: BLE001
            self.close()
            raise TransportError(f"SSH 登录后提示符同步失败：{e}") from e

    def run_command(self, command: str) -> str:
        """只读命令：命令错误同步后重发一次；会话断开自动重连一次。

        配置变更走 send_config，绝不自动重发。
        """
        try:
            return self._run_command_once(command)
        except TransportError as e:
            text = str(e).lower()
            if any(token in text for token in (
                    "断开", "closed", "disconnect", "eof", "socket",
                    "connection reset", "broken pipe", "channel")):
                self.close()
                return self._run_command_once(command)
            raise

    def _run_command_once(self, command: str) -> str:
        conn = self._connect()
        # v1.8 统一超时分级（command_policy.command_timeout，SSH/Console 共用）
        read_timeout = command_timeout(command)
        try:
            output = conn.send_command(command, read_timeout=read_timeout)
            if _SSH_COMMAND_ERROR_RE.search(output or ""):
                self._synchronize_prompt()
                output = conn.send_command(command, read_timeout=read_timeout)
            return output
        except TransportError:
            raise
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"命令执行失败（{command}）：{e}") from e

    def send_config(self, lines: list[str]) -> str:
        conn = self._connect()
        # 整段下发超时取各行分级最大值，且不低于原 120 秒
        read_timeout = max([120.0] + [command_timeout(line)
                                       for line in (lines or [])])
        try:
            return conn.send_config_set(lines, read_timeout=read_timeout)
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"配置下发失败：{e}") from e

    def _ssh_prompt(self) -> str:
        conn = self._connect()
        try:
            return str(conn.find_prompt() or "")
        except Exception:
            return str(getattr(conn, "base_prompt", "") or "")

    def execute_sequence(self, items: list[dict], progress_callback=None) -> dict:
        """SSH 同一会话逐行执行审批序列，提示符判定视图，失败即停。"""
        conn = self._connect()
        vendor = self.device.get("vendor") or "unknown"
        lines = [deepcopy(item) for item in (items or [])]
        for idx, item in enumerate(lines, start=1):
            item.setdefault("index", idx)
            item["status"] = "pending"
            item.setdefault("output", "")
            item.setdefault("error_classification", {})
        result = {"success": True, "lines": lines, "stopped_at": None,
                  "warnings": [], "cleanup": "", "final_view": {}}
        prompt = self._ssh_prompt()
        # 若残留在配置视图，先 return/end 恢复到序列起点。
        if view_from_prompt(prompt, vendor).get("kind") not in ("user", "privileged", "unknown"):
            try:
                exit_cmd = "end" if vendor in ("ruijie", "cisco") else "return"
                conn.write_channel(exit_cmd + "\r\n")
                conn.read_until_prompt(read_timeout=15)
                prompt = self._ssh_prompt()
                result["cleanup"] = "执行前已从残留配置视图恢复"
            except Exception as exc:  # noqa: BLE001
                for item in lines:
                    item["status"] = "skipped"
                result.update(success=False, stopped_at=0,
                              cleanup=f"恢复视图失败：{exc}")
                return result

        def fail(pos, item, message, classification=None):
            item["status"] = "failed"
            item["error"] = message
            item["error_classification"] = classification or {
                "category": "unknown_error", "label": "执行失败",
                "suggested_action": message}
            for rest in lines[pos + 1:]:
                rest["status"] = "skipped"
            result.update(success=False, stopped_at=item.get("index"))
            current_prompt = self._ssh_prompt()
            if view_from_prompt(current_prompt, vendor).get("kind") not in (
                    "user", "privileged", "unknown"):
                try:
                    exit_cmd = "end" if vendor in ("ruijie", "cisco") else "return"
                    conn.write_channel(exit_cmd + "\r\n")
                    conn.read_until_prompt(read_timeout=15)
                    result["cleanup"] = "失败后已恢复到用户/特权视图，未自动回退已执行行"
                except Exception:  # noqa: BLE001
                    result["cleanup"] = "失败后恢复视图未确认，请人工核对提示符"
            result["final_view"] = view_from_prompt(self._ssh_prompt(), vendor)
            return result

        def nav_warn(item, message):
            item["status"] = "skipped"
            item["navigation_warning"] = message
            item["error"] = ""
            item["error_classification"] = {}
            result["warnings"].append(
                f"第 {item.get('index')} 行导航「{item.get('command')}」"
                f"未完成（{message}），不影响已生效配置。")

        for pos, item in enumerate(lines):
            command = str(item.get("command") or "").strip()
            prompt = self._ssh_prompt()
            actual_view = view_from_prompt(prompt, vendor)
            actual = actual_view.get("kind") or "unknown"
            expected = (item.get("view_before") or {}).get("kind") or "unknown"
            pure_nav = is_pure_navigation(command)
            if pure_nav and navigation_should_skip(command, actual):
                item["status"] = "executed"
                item["skipped_navigation"] = True
                item["actual_view_before"] = actual_view
                item["actual_view_after"] = actual_view
                item["note"] = (f"已在{actual_view.get('label') or actual}，"
                                "导航行无需发送，视为完成")
                _notify_progress(progress_callback, pos + 1, len(lines),
                                 command, "running")
                continue
            if not (pure_nav or expected == "unknown" or actual == "unknown"
                    or expected == actual
                    or {expected, actual} <= {"user", "privileged"}):
                return fail(pos, item,
                            f"视图不符，未发送该行：期望{item.get('view_label') or expected}，"
                            f"设备当前为{actual_view.get('label') or actual}（{prompt}）。",
                            {"category": "wrong_mode", "label": "视图/模式不对",
                             "suggested_action": "已在发送前停住，请按完整序列重新提案。"})
            item["status"] = "running"
            item["actual_view_before"] = actual_view
            _notify_progress(progress_callback, pos + 1, len(lines),
                             command, "running")
            try:
                # send_command_timing + read_until_prompt 能跟随配置子视图提示符变化；
                # 逐行按统一超时分级等待（完整配置 180s、日志 90s、ping 按计数等）
                line_timeout = command_timeout(command)
                output = conn.send_command_timing(command, read_timeout=2)
                output = (output or "") + conn.read_until_prompt(
                    read_timeout=line_timeout)
                if re.search(r"(?i)(continue\?|\[y/n\]|\[yes/no\])", output or ""):
                    conn.write_channel("y\r\n")
                    output += conn.read_until_prompt(read_timeout=line_timeout)
            except Exception as exc:  # noqa: BLE001
                item["output"] = str(exc)[-2000:]
                if pure_nav:
                    nav_warn(item, str(exc))
                    continue
                return fail(pos, item, f"SSH 序列执行失败：{exc}", {
                    "category": "transport_error", "label": "传输/超时错误",
                    "suggested_action": "已停止后续行；确认已执行行影响后再决定回退。"})
            item["output"] = (output or "")[:8000]
            item["actual_view_after"] = view_from_prompt(self._ssh_prompt(), vendor)
            classification = classify_device_error(
                output, command=command, vendor=vendor, mode=actual)
            item["error_classification"] = classification
            if classification.get("category") not in (None, "", "none"):
                if pure_nav:
                    nav_warn(item, (output or "").strip()[-300:]
                             or classification.get("label") or "导航未完成")
                    continue
                return fail(pos, item,
                            f"第 {item.get('index')} 行执行失败（{classification.get('label')}）："
                            f"{(output or '').strip()[-500:]}", classification)
            item["status"] = "executed"
        result["final_view"] = view_from_prompt(self._ssh_prompt(), vendor)
        return result

    def close(self):
        if self._conn is not None:
            try:
                self._conn.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self._conn = None




# Mock 状态：同一演示设备第二次拉配置时返回变更后的版本，便于演示 diff；
# 一旦走过配置下发，切换为有状态模式（下发/回滚真实改变当前配置）。
_mock_state: dict[str, dict] = {}
_mock_lock = threading.Lock()
_mock_started_at = time.time()


def _state_for(key: str, data: dict) -> dict:
    with _mock_lock:
        state = _mock_state.get(key)
        if state is None:
            state = {"config": data["configs"][0], "config_calls": 0, "deployed": False}
            _mock_state[key] = state
        return state


def reset_mock_state() -> None:
    """测试/演示重置用：清空模拟设备状态。"""
    with _mock_lock:
        _mock_state.clear()


class MockTransport(Transport):
    def __init__(self, device: dict):
        self.device = device
        self.data = MOCK_BY_KEY[device["mock_key"]]
        self.state = _state_for(device["mock_key"], self.data)

    # ---- MikroTik RouterOS 演示（v3.0.0，未真机验证） ----
    def _ros_error(self, command: str) -> str | None:
        """语法可疑时返回 RouterOS 风格报错，否则 None。"""
        verdict = judge_command("mikrotik", command)
        if verdict["verdict"] != "suspicious":
            return None
        parsed = parse_ros_command(command, "mikrotik")
        if parsed and parsed["path"] and parsed["path"][0] not in (
                "interface", "ip", "ipv6", "system", "user", "routing",
                "queue", "tool", "file", "disk", "certificate", "radius",
                "snmp", "mpls", "ppp", "caps-man", "container", "log",
                "port", "wireless", "wifi", "qos", "switch"):
            return (f"bad command name {parsed['path'][0]} "
                    f"(line 1 column 2)")
        return f"syntax error (line 1 column 1)\n{verdict['reason']}"

    def _ros_run_command(self, command: str) -> str | None:
        error = self._ros_error(command)
        if error:
            return error
        parsed = parse_ros_command(command, "mikrotik")
        if not parsed:
            return None
        path, verb = tuple(parsed["path"]), parsed["verb"]
        if path == ("interface",) and verb == "print" \
                and "stats" in parsed["args"].lower():
            return self._traffic_output()
        outputs = self.data["outputs"]
        mapping = {
            (("interface", "bridge", "port"), "print"): "bridge_port",
            (("interface", "bridge", "vlan"), "print"): "bridge_vlan",
            (("interface", "bridge", "host"), "print"): "mac",
            (("system", "identity"), "print"): "identity",
            (("system", "identity"), "get"): "identity",
            (("ip", "address"), "print"): "ip_address",
            (("system", "resource"), "print"): "version",
            (("interface",), "print"): "interfaces",
        }
        key = mapping.get((path, verb))
        if key:
            return outputs.get(key, "")
        if path == ("interface", "ethernet") and verb == "monitor":
            target = parsed["args"].split()[0] if parsed["args"].split() \
                else "qsfp28-1-1"
            return (f"                   name: {target}\n"
                    "                 status: link-ok\n"
                    "               auto-negotiation: done\n"
                    "                   rate: 100Gbps\n"
                    "            full-duplex: yes\n"
                    "      sfp-module-present: yes\n"
                    "      sfp-rx-power: -2.41dBm\n"
                    "      sfp-tx-power: -1.85dBm")
        if verb == "ping":
            target = parsed["args"].split()[0] if parsed["args"].split() \
                else "10.0.0.254"
            return (f"  SEQ HOST                                     SIZE TTL TIME  STATUS\n"
                    f"    0 {target:<40} 56  64 1ms\n"
                    f"    1 {target:<40} 56  64 1ms\n"
                    "    sent=2 received=2 packet-loss=0% "
                    "min-rtt=1ms avg-rtt=1ms max-rtt=1ms")
        if verb == "export":
            return self._next_config()
        return None

    def _ros_send_config(self, lines: list[str]) -> str:
        """模拟 RouterOS 下发：逐行受理，菜单行只切换上下文，
        相对行按当前菜单拼全路径存入演示配置；语法错误返回
        RouterOS 风格报错并停止后续行（已受理行保留，与真机一致）。"""
        outputs = []
        menu = ""
        accepted = []
        for raw in lines:
            line = str(raw).strip()
            if not line:
                continue
            error = self._ros_error(line)
            if error:
                outputs.append(error)
                break
            parsed = parse_ros_command(line, "mikrotik")
            if parsed and parsed["menu_only"]:
                if parsed["nav"] == "/":
                    menu = ""
                elif parsed["nav"] == "..":
                    menu = menu.rsplit("/", 1)[0]
                else:
                    menu = "/" + "/".join(parsed["path"])
                outputs.append(f"[演示模式] 已执行: {line}")
                continue
            if parsed and not parsed["absolute"] and menu:
                accepted.append(f"{menu}/{line}")
            else:
                accepted.append(line)
            outputs.append(f"[演示模式] 已执行: {line}")
        with _mock_lock:
            self.state["deployed"] = True
            if accepted:
                current = self.state["config"].rstrip("\n")
                self.state["config"] = current + "\n" + "\n".join(accepted) + "\n"
        return "\n".join(outputs)

    def run_command(self, command: str) -> str:
        segments = split_pipe_segments(command)
        if len(segments) > 1:
            base_output = self.run_command(segments[0])
            return _apply_pipe_filters(base_output, segments[1:])
        if self.device.get("vendor") == "mikrotik":
            ros_output = self._ros_run_command(command)
            if ros_output is not None:
                return ros_output
        vlan_cmd = re.match(
            r"(?i)(?:display\s+vlan|show\s+vlan(?:\s+id)?)\s+(\d+)\s*$",
            command.strip())
        if vlan_cmd:
            return self._vlan_output(int(vlan_cmd.group(1)))
        if re.match(r"(?i)display\s+port\s+vlan\s*$", command.strip()):
            return self._port_vlan_output()
        cmds = vendor_commands(self.device["vendor"])
        # 精确匹配模板命令
        for item, tpl in cmds.items():
            if command.strip().lower() == tpl.lower():
                if item == "config":
                    return self._next_config()
                if item == "traffic":
                    return self._traffic_output()
                return self.data["outputs"].get(item, "")
        # 对话助手自由只读命令：按关键词映射到最接近的回显
        low = command.lower()
        keyword_map = [
            ("transceiver", "optical"), ("optical", "optical"),
            ("dhcp", "dhcp"), ("stp", "stp"), ("spanning", "stp"),
            ("arp", "arp"), ("mac", "mac"),
            ("cpu", "cpu"), ("memory", "memory"), ("interface", "interfaces"),
            ("route", "routes"), ("log", "log"), ("lldp", "lldp"),
            ("environment", "environment"), ("version", "version"),
            ("current-configuration", "config"), ("running-config", "config"),
        ]
        for kw, item in keyword_map:
            if kw in low:
                if item == "config":
                    return self._next_config()
                return self.data["outputs"].get(item, "")
        if low.startswith("ping"):
            return (
                "PING 10.0.0.254: 56 data bytes, press CTRL_C to break\n"
                "Reply from 10.0.0.254: bytes=56 Sequence=1 ttl=255 time=1 ms\n"
                "Reply from 10.0.0.254: bytes=56 Sequence=2 ttl=255 time=1 ms\n"
                "--- 10.0.0.254 ping statistics ---\n"
                "2 packet(s) transmitted, 2 packet(s) received, 0.00% packet loss"
            )
        return f"[演示模式] 模拟设备未预置命令回显：{command}"

    def _vlan_members(self) -> dict:
        with _mock_lock:
            return {int(k): list(v) for k, v in
                    (self.state.get("vlan_members") or {}).items()}

    def _vlan_output(self, vlan_id: int) -> str:
        members = self._vlan_members().get(vlan_id) or []
        config = self.state.get("config") or ""
        exists = bool(members) or bool(re.search(
            rf"(?im)^\s*vlan\s+(?:batch\s+[^\n]*\b{vlan_id}\b|{vlan_id}\s*$)",
            config))
        if not exists:
            return "Error: The VLAN does not exist."
        wrapped = []
        for i in range(0, len(members), 4):
            wrapped.append(" ".join(members[i:i + 4]))
        if self.device.get("vendor") in ("cisco", "ruijie"):
            return (f"VLAN Name                             Status    Ports\n"
                    f"---- -------------------------------- --------- "
                    f"-------------------------------\n"
                    f"{vlan_id:<4} VLAN{vlan_id:04d}                         "
                    f"active    {', '.join(members)}")
        return (f"VID  Status  Property      MAC-LRN  Statistics  Description\n"
                f"{vlan_id:<4} enable  default       enable   disable     "
                f"VLAN {vlan_id:04d}\n"
                f"Tagged   Port: \n"
                f"Untagged Port: " + "\n               ".join(wrapped))

    def _port_vlan_output(self) -> str:
        rows = ["Port                     Link Type    PVID  Trunk VLAN List",
                "-" * 79]
        seen = {}
        for vlan_id, members in self._vlan_members().items():
            for name in members:
                seen[name] = vlan_id
        for name in sorted(seen):
            rows.append(f"{name:<24} access       {seen[name]:<5} -")
        return "\n".join(rows)

    def _apply_vlan_assignments(self, lines) -> None:
        """跟踪演示设备 VLAN 成员：下发/回退真实改变 display vlan 结果。"""
        members_now: list[str] = []
        with _mock_lock:
            vlan_members = self.state.setdefault("vlan_members", {})
            for ln in lines:
                text = str(ln).strip()
                low = text.lower()
                nav = re.match(r"(?i)port-group\s+group-member\s+(.+)$", text) \
                    or re.match(r"(?i)interface\s+range\s+(.+)$", text)
                if nav:
                    members_now = []
                    tokens = nav.group(1).replace(",", " ").split()
                    k = 0
                    while k < len(tokens):
                        if k + 2 < len(tokens) and tokens[k + 1].lower() == "to":
                            parsed = parse_interface_target(
                                f"{tokens[k]}~{tokens[k + 2]}")
                            k += 3
                        else:
                            parsed = parse_interface_target(tokens[k])
                            k += 1
                        if parsed:
                            members_now.extend(parsed["interfaces"])
                    continue
                iface = re.match(r"(?i)interface\s+(\S+)$", text)
                if iface:
                    parsed = parse_interface_target(iface.group(1))
                    members_now = parsed["interfaces"] if parsed else []
                    continue
                assign = re.match(
                    r"(?i)(?:port\s+default\s+vlan|port\s+access\s+vlan|"
                    r"switchport\s+access\s+vlan)\s+(\d+)\s*$", text)
                if assign and members_now:
                    vlan_id = int(assign.group(1))
                    for other in list(vlan_members):
                        vlan_members[other] = [
                            n for n in vlan_members[other]
                            if n not in members_now]
                    current = vlan_members.setdefault(vlan_id, [])
                    for name in members_now:
                        if name not in current:
                            current.append(name)
                    continue
                if re.match(r"(?i)(undo\s+port\s+(default|access)\s+vlan|"
                            r"no\s+switchport\s+access\s+vlan)\s*$", text) \
                        and members_now:
                    for other in list(vlan_members):
                        vlan_members[other] = [
                            n for n in vlan_members[other]
                            if n not in members_now]

    def _traffic_output(self) -> str:
        """按流量画像动态生成计数器：基数 + 速率 × 进程运行秒数。"""
        profile = TRAFFIC_PROFILES.get(self.device["mock_key"], {})
        elapsed = max(0.0, time.time() - _mock_started_at)
        lines = ["Interface          InOctets       OutOctets      InErrors  OutErrors"]
        for iface, (in_base, out_base, in_rate, out_rate, in_err, out_err) in profile.items():
            lines.append(
                f"{iface:<18} {int(in_base + in_rate * elapsed):<14} "
                f"{int(out_base + out_rate * elapsed):<14} {in_err:<9} {out_err}"
            )
        return "\n".join(lines)

    def _next_config(self) -> str:
        with _mock_lock:
            self.state["config_calls"] += 1
            # 未下发过配置时：第二次拉取自动切换到变更版，演示 diff
            if not self.state["deployed"] and self.state["config_calls"] >= 2:
                configs = self.data["configs"]
                self.state["config"] = configs[min(1, len(configs) - 1)]
            return self.state["config"]

    def send_config(self, lines: list[str]) -> str:
        """模拟下发：把配置行合并进当前配置（同名行不重复添加），回显逐行确认。

        回滚时下发的是回滚点全文（行数很多且含 sysname/hostname 头），
        此时直接以全文替换当前配置，模拟真实回滚效果。
        """
        if self.device.get("vendor") == "mikrotik":
            return self._ros_send_config(lines)
        clean = [ln.rstrip() for ln in lines if ln.strip() and ln.strip() != "#"
                 and ln.strip().lower() not in (
                     "system-view", "configure terminal", "quit", "exit",
                     "return", "end")]
        self._apply_vlan_assignments(clean)
        with _mock_lock:
            self.state["deployed"] = True
            if len(clean) >= 8 and any(
                ln.strip().startswith(("sysname", "hostname", "!Software"))
                for ln in clean[:3]
            ):
                self.state["config"] = "\n".join(clean) + "\n"
            else:
                current_lines = self.state["config"].splitlines()
                existing = {ln.strip() for ln in current_lines}
                insert_at = len(current_lines)
                for i, ln in enumerate(current_lines):
                    if ln.strip() in ("return", "end"):
                        insert_at = i
                        break
                # undo/no 行模拟真实撤销：删除对应配置行，不把撤销命令本身写入配置。
                removals = []
                additions = []
                for ln in clean:
                    stripped = ln.strip()
                    if stripped.lower().startswith(("undo ", "no ")):
                        removals.append(stripped.split(None, 1)[1].strip().lower())
                    else:
                        additions.append(ln)
                if removals:
                    current_lines = [ln for ln in current_lines
                                     if ln.strip().lower() not in removals]
                    existing = {ln.strip() for ln in current_lines}
                added = [ln for ln in additions if ln.strip() not in existing]
                new_lines = (current_lines[:insert_at] + ["#"] + added
                             + current_lines[insert_at:])
                self.state["config"] = "\n".join(new_lines) + "\n"
        return "\n".join(f"[演示模式] 已执行: {ln}" for ln in clean)

    def execute_sequence(self, items: list[dict], progress_callback=None) -> dict:
        """演示 SSH 设备按视图状态逐行执行；裸 ip address 会真实报错。"""
        lines = [deepcopy(item) for item in (items or [])]
        for idx, item in enumerate(lines, start=1):
            item.setdefault("index", idx)
            item["status"] = "pending"
            item.setdefault("output", "")
            item.setdefault("error_classification", {})
        family_ios = self.device.get("vendor") in ("ruijie", "cisco")
        current = {"kind": "privileged" if family_ios else "user", "target": "",
                   "label": "特权视图" if family_ios else "用户视图", "prompt": ""}
        result = {"success": True, "lines": lines, "stopped_at": None,
                  "warnings": [], "cleanup": "", "final_view": current}
        for pos, item in enumerate(lines):
            command = str(item.get("command") or "").strip()
            expected = (item.get("view_before") or {}).get("kind") or "unknown"
            pure_nav = is_pure_navigation(command)
            if pure_nav and navigation_should_skip(command, current["kind"]):
                item["status"] = "executed"
                item["skipped_navigation"] = True
                item["actual_view_before"] = deepcopy(current)
                item["actual_view_after"] = deepcopy(current)
                item["note"] = "已在目标视图，导航行无需发送，视为完成"
                _notify_progress(progress_callback, pos + 1, len(lines),
                                 command, "running")
                continue
            if not (pure_nav or expected == "unknown"
                    or expected == current["kind"]
                    or {expected, current["kind"]} <= {"user", "privileged"}):
                item["status"] = "failed"
                item["error"] = (f"视图不符，未发送该行：期望{item.get('view_label') or expected}，"
                                 f"当前{current.get('label')}")
                item["error_classification"] = {
                    "category": "wrong_mode", "label": "视图/模式不对",
                    "suggested_action": "请按完整序列重新提案。"}
                for rest in lines[pos + 1:]:
                    rest["status"] = "skipped"
                result.update(success=False, stopped_at=item.get("index"),
                              final_view=current)
                return result
            item["actual_view_before"] = deepcopy(current)
            _notify_progress(progress_callback, pos + 1, len(lines),
                             command, "running")
            if item.get("classification") == "readonly":
                item["output"] = self.run_command(command)
            elif item.get("is_navigation"):
                item["output"] = ""
            else:
                context = item.get("view_before") or {}
                prefix = []
                if self.device.get("vendor") == "mikrotik" \
                        and str(context.get("target") or "").startswith("/") \
                        and not command.startswith("/"):
                    # RouterOS 相对行带菜单上下文下发
                    prefix = [str(context["target"])]
                if context.get("kind") == "interface" and context.get("target"):
                    target = str(context["target"])
                    parsed = parse_interface_target(target)
                    if parsed and parsed["count"] > 1:
                        vendor = self.device.get("vendor")
                        if vendor == "huawei":
                            prefix = [f"port-group group-member "
                                      f"{parsed['first']} to {parsed['last']}"]
                        else:
                            prefix = [f"interface range {parsed['first']} "
                                      f"to {parsed['last']}"]
                    elif re.match(r"(?i)(port-group|interface\s+range)\b",
                                  target):
                        prefix = [target]
                    else:
                        prefix = [f"interface {target}"]
                item["output"] = self.send_config(prefix + [command])
            if self.device.get("vendor") == "mikrotik" and re.search(
                    r"(?im)^(bad command name|syntax error|failure:)",
                    item.get("output") or ""):
                item["status"] = "failed"
                item["error"] = (item.get("output") or "").strip()[-500:]
                item["error_classification"] = {
                    "category": "syntax_error", "label": "RouterOS 语法错误",
                    "suggested_action": "核对路径/动词/参数后重新提案。"}
                for rest in lines[pos + 1:]:
                    rest["status"] = "skipped"
                result.update(success=False, stopped_at=item.get("index"),
                              final_view=current)
                return result
            current = deepcopy(item.get("view_after") or current)
            item["actual_view_after"] = deepcopy(current)
            item["status"] = "executed"
        result["final_view"] = current
        return result

    def close(self):
        pass


def make_transport(device: dict, password: str = "",
                   fernet_key: bytes | None = None) -> Transport:
    """按设备类型创建传输：

    - connection_type='console' 且 is_mock -> MockSerialTransport（演示串口）
    - connection_type='console' 且非 mock -> SerialTransport（真实串口）
    - is_mock（SSH 演示）-> MockTransport；其余 -> SSHTransport

    fernet_key 提供时，用它解密 device['enable_password_enc'] 作为
    Console 特权（enable/super）密码；解密走延迟导入，避免与 crypto 循环依赖。
    调用方用完应 close()（可重复调用），Console 会释放串口独占锁。
    """
    connection_type = str(device.get("connection_type") or "ssh").lower()
    if connection_type == "console":
        enable_password = ""
        enable_enc = device.get("enable_password_enc") or ""
        new_enc = device.get("console_new_password_enc") or ""
        new_password = None
        if fernet_key and (enable_enc or new_enc):
            from ..crypto import decrypt_text  # 延迟导入，避免循环

            if enable_enc:
                enable_password = decrypt_text(fernet_key, enable_enc)
            if new_enc:
                new_password = decrypt_text(fernet_key, new_enc) or None
        # 延迟导入：serial_transport 反过来依赖本模块的 Transport 基类
        from .serial_transport import MockSerialTransport, SerialTransport

        if device.get("is_mock"):
            return MockSerialTransport(device, password, enable_password, new_password)
        return SerialTransport(device, password, enable_password, new_password)
    if device.get("is_mock"):
        return MockTransport(device)
    return SSHTransport(device, password)
