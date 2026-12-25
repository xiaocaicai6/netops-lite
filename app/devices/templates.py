"""各厂商只读巡检命令模板。

华为/华三/锐捷/思科为 display/show 类只读命令；MikroTik RouterOS
为路径式 print/export 只读命令（无视图层级，命令自带菜单上下文）。
全部模板命令必须通过 command_policy.validate_readonly_command。
"""

VENDORS = {
    "huawei": {
        "label": "华为",
        "netmiko_type": "huawei",
        "commands": {
            "version": "display version",
            "cpu": "display cpu-usage",
            "memory": "display memory-usage",
            "interfaces": "display interface brief",
            "routes": "display ip routing-table",
            "log": "display logbuffer",
            "lldp": "display lldp neighbor brief",
            "environment": "display environment",
                        "traffic": "display interface",
            "optical": "display transceiver diagnosis interface",
            "dhcp": "display dhcp server statistics",
            "stp": "display stp brief",
            "arp": "display arp all",
            "mac": "display mac-address",
            "config": "display current-configuration",
        },
    },
    "h3c": {
        "label": "华三 H3C",
        "netmiko_type": "hp_comware",
        "commands": {
            "version": "display version",
            "cpu": "display cpu-usage",
            "memory": "display memory",
            "interfaces": "display interface brief",
            "routes": "display ip routing-table",
            "log": "display logbuffer",
            "lldp": "display lldp neighbor-information list",
            "environment": "display environment",
                        "traffic": "display interface",
            "optical": "display transceiver diagnosis interface",
            "dhcp": "display dhcp server statistics",
            "stp": "display stp brief",
            "arp": "display arp all",
            "mac": "display mac-address",
            "config": "display current-configuration",
        },
    },
    "ruijie": {
        "label": "锐捷",
        "netmiko_type": "ruijie_os",
        "commands": {
            "version": "show version",
            "cpu": "show cpu",
            "memory": "show memory",
            "interfaces": "show interfaces status",
            "routes": "show ip route",
            "log": "show logging",
            "lldp": "show lldp neighbors",
            "environment": "show environment",
                        "traffic": "show interfaces counters",
            "optical": "show interfaces transceiver diagnosis",
            "dhcp": "show ip dhcp server statistics",
            "stp": "show spanning-tree summary",
            "arp": "show arp",
            "mac": "show mac-address-table",
            "config": "show running-config",
        },
    },
    "cisco": {
        "label": "思科 Cisco",
        "netmiko_type": "cisco_ios",
        "commands": {
            "version": "show version",
            "cpu": "show processes cpu",
            "memory": "show memory statistics",
            "interfaces": "show interfaces",
            "routes": "show ip route",
            "log": "show logging",
            "lldp": "show lldp neighbors",
            "environment": "show environment all",
                        "traffic": "show interfaces counters",
            "optical": "show interfaces transceiver detail",
            "dhcp": "show ip dhcp server statistics",
            "stp": "show spanning-tree summary",
            "arp": "show ip arp",
            "mac": "show mac address-table",
            "config": "show running-config",
        },
    },
    "mikrotik": {
        "label": "MikroTik RouterOS",
        # netmiko 官方支持的 device_type（PLATFORMS 页列 mikrotik_routeros）
        "netmiko_type": "mikrotik_routeros",
        "commands": {
            "version": "/system/resource/print",
            "cpu": "/system/resource/cpu/print",
            "memory": "/system/resource/print",
            "interfaces": "/interface/print",
            "routes": "/ip/route/print",
            "log": "/log/print",
            "lldp": "/ip/neighbor/print",
            "environment": "/system/health/print",
            "traffic": "/interface/print stats",
            "optical": "/interface/ethernet/print",
            "dhcp": "/ip/dhcp-server/print",
            "stp": "/interface/bridge/print",
            "arp": "/ip/arp/print",
            "mac": "/interface/bridge/host/print",
            "config": "/export",
        },
    },
    "unknown": {
        "label": "未知/其他厂商",
        "netmiko_type": "generic",
        "commands": {
            "version": "display version",
            "cpu": "display cpu-usage",
            "memory": "display memory-usage",
            "interfaces": "display interface brief",
            "routes": "display ip routing-table",
            "log": "display logbuffer",
            "lldp": "display lldp neighbor brief",
            "environment": "display environment",
            "traffic": "display interface",
            "optical": "display transceiver diagnosis interface",
            "dhcp": "display dhcp server statistics",
            "stp": "display stp brief",
            "arp": "display arp all",
            "mac": "display mac-address",
            "config": "display current-configuration",
        },
    },
}

# 巡检采集项顺序（config 单独走备份流程，不进巡检）
INSPECTION_ITEMS = ["version", "cpu", "memory", "interfaces", "routes", "log", "lldp", "environment"]


def vendor_commands(vendor: str) -> dict:
    return VENDORS.get(vendor, VENDORS["unknown"])["commands"]

# 全部可采集项（巡检模板可勾选；config 走备份流程不进巡检）
ITEM_LABELS = {
    "version": "版本信息", "cpu": "CPU 使用率", "memory": "内存使用率",
    "interfaces": "接口状态与错包", "routes": "路由表摘要", "log": "日志",
    "lldp": "LLDP 邻居", "environment": "温度/电源/风扇",
    "traffic": "接口流量计数器", "optical": "光模块功率",
    "dhcp": "DHCP 统计", "stp": "生成树状态", "arp": "ARP 表", "mac": "MAC 地址表",
}
ALL_ITEMS = list(ITEM_LABELS.keys())
