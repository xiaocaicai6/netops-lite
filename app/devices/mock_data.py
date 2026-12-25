"""演示模式模拟设备数据：3 台设备，含真实感回显与预置异常。

预置异常（巡检应能检出）：
- 核心交换机-华为：CPU 87%（警告）、GE0/0/24 接口 down、日志含 error
- 接入交换机-华三：GE1/0/12 入方向错包 15234（严重）
- 汇聚交换机-锐捷：基本正常，日志有一条链路 down 记录
拓扑：核心-华为 — 汇聚-锐捷 — 接入-华三，另核心与接入有一条直连备份链路。

另有 Console 演示设备 MOCK_CONSOLE_DEVICE（华为串口接入），单独定义、
不加入 MOCK_DEVICES，避免影响既有演示设备计数/拓扑；只进 MOCK_BY_KEY，
由上层按需播种为 connection_type='console'、is_mock=1 的设备。
"""

MOCK_DEVICES = [
    {
        "mock_key": "mock_huawei_core",
        "name": "核心交换机-华为",
        "vendor": "huawei",
        "model": "S12700E-8",
        "ip": "10.0.0.1",
        "group_name": "演示环境",
        "outputs": {
            "version": """Huawei Versatile Routing Platform Software
VRP (R) software, Version 5.170 (S12700E V200R019C10SPC500)
Copyright (C) 2000-2025 HUAWEI TECH CO., LTD
HUAWEI S12700E-8 Routing Switch uptime is 186 days, 4 hours, 22 minutes""",
            "cpu": """CPU Usage: 87% Max: 96%
CPU utilization for five seconds: 87%; one minute: 84%; five minutes: 79%""",
            "memory": """Memory Using Percentage Is: 62%
Total Memory Used Is: 3250585600 bytes
Total Memory Free Is: 1992294400 bytes""",
            "interfaces": """Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors
GE0/0/1                     up    up        12%   18%            0          0
GE0/0/2                     up    up        45%   52%            3          0
GE0/0/3                     up    up         8%    6%            0          0
XGE0/0/1                    up    up        61%   58%           12          1
XGE0/0/2                    up    up        33%   29%            0          0
GE0/0/24                    down  down       0%    0%            0          0
Vlanif10                    up    up         -     -             0          0
Vlanif20                    up    up         -     -             0          0""",
            "routes": """Route Flags: R - relay, D - download to fib
Total routes: 128
Destination/Mask    Proto   Pre  Cost  Flags NextHop         Interface
0.0.0.0/0           Static  60   0     RD    10.0.0.254      GE0/0/1
10.0.0.0/24         Direct  0    0     D     10.0.0.1        Vlanif10
10.0.20.0/24        Direct  0    0     D     10.0.20.1       Vlanif20
10.1.0.0/16         OSPF    10   20    D     10.0.0.2        XGE0/0/1""",
            "log": """Dec 18 2026 08:12:03 CORE-HW %%01IFNET/4/LINK_STATE(l)[10231]: Interface GigabitEthernet0/0/24 has turned into DOWN state.
Dec 18 2026 08:15:44 CORE-HW %%01CPU/4/CPU_USAGE_HIGH(l)[10240]: CPU usage exceeded the threshold. (CpuUsage=87%, Threshold=80%)
Dec 18 2026 09:02:11 CORE-HW %%01SNMP/4/SNMP_FAIL(l)[10255]: SNMP request from 10.0.0.99 failed authentication.
Dec 18 2026 10:30:00 CORE-HW %%01SHELL/5/CMDRECORD(l)[10260]: User admin executed display cpu-usage.""",
            "lldp": """Local Interface: XGE0/0/1
Neighbor Device: 汇聚交换机-锐捷
Neighbor Interface: Ten-GigabitEthernet1/0/25
Local Interface: GE0/0/3
Neighbor Device: 接入交换机-华三
Neighbor Interface: GE1/0/48""",
            "environment": """Temperature: 41
Power 1 status: Normal
Fan 1 status: Normal""",
            "optical": """Interface    RxPower(dBm)  TxPower(dBm)  Temperature(C)
XGE0/0/1     -8.52         -6.31         38
XGE0/0/2     -9.10         -6.85         39
GE0/0/3      -27.90        -7.10         41""",
            "dhcp": """DHCP server statistics:
  Discover packets received: 15234
  Offer packets sent: 15230
  Request packets received: 14890
  Ack packets sent: 14888
  Address pool usage: 62%""",
            "stp": """MSTID 0  Root bridge: 32768.4c1f-cc12-3401 (this bridge)
Topology changes: 3, last change 2 days ago
GE0/0/1  FORWARDING   XGE0/0/1  FORWARDING   GE0/0/3  FORWARDING""",
            "arp": """IP ADDRESS      MAC ADDRESS     EXPIRE(M) TYPE        INTERFACE
10.0.0.2        001a-2b3c-4d02  18        D-0         XGE0/0/1
10.0.0.3        001a-2b3c-4d03  15        D-0         GE0/0/3
10.0.0.254      001a-2b3c-4dfe  20        D-0         GE0/0/1
Total: 3""",
            "mac": """MAC Address    VLAN    Port
001a-2b3c-4d02 10      XGE0/0/1
001a-2b3c-4d03 10      GE0/0/3
Total items: 2""",
        },
        "configs": [
            """!Software Version V200R019C10SPC500
sysname CORE-HW
#
vlan batch 10 20 30
#
interface Vlanif10
 ip address 10.0.0.1 255.255.255.0
#
interface Vlanif20
 ip address 10.0.20.1 255.255.255.0
#
interface GigabitEthernet0/0/1
 description TO-FIREWALL
 ip address 10.0.0.253 255.255.255.252
#
ip route-static 0.0.0.0 0.0.0.0 10.0.0.254
#
user-interface vty 0 4
 authentication-mode aaa
 protocol inbound ssh
#
return""",
            """!Software Version V200R019C10SPC500
sysname CORE-HW
#
vlan batch 10 20 30 40
#
interface Vlanif10
 ip address 10.0.0.1 255.255.255.0
#
interface Vlanif20
 ip address 10.0.20.1 255.255.255.0
#
interface Vlanif40
 description NEW-OFFICE-FLOOR
 ip address 10.0.40.1 255.255.255.0
#
interface GigabitEthernet0/0/1
 description TO-FIREWALL
 ip address 10.0.0.253 255.255.255.252
#
ip route-static 0.0.0.0 0.0.0.0 10.0.0.254
#
user-interface vty 0 4
 authentication-mode aaa
 protocol inbound ssh
#
return""",
        ],
    },
    {
        "mock_key": "mock_ruijie_agg",
        "name": "汇聚交换机-锐捷",
        "vendor": "ruijie",
        "model": "RG-S5750C-28GT4XS-H",
        "ip": "10.0.0.2",
        "group_name": "演示环境",
        "outputs": {
            "version": """Ruijie Networks RG-S5750C-28GT4XS-H
System software Version 12.5(4)B0701
Uptime is 92 days, 7 hours, 15 minutes""",
            "cpu": """CPU Usage: 34%
CPU utilization for five seconds: 34%; one minute: 31%; five minutes: 29%""",
            "memory": """Memory usage: 48%
Total: 1073741824 bytes, Used: 515396075 bytes""",
            "interfaces": """Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors
GigabitEthernet1/0/1        up    up        22%   19%            0          0
GigabitEthernet1/0/2        up    up        15%   11%            2          0
Ten-GigabitEthernet1/0/25   up    up        58%   61%            5          0
Ten-GigabitEthernet1/0/26   up    up        40%   44%            0          0
Vlanif10                    up    up         -     -             0          0""",
            "routes": """Total routes: 46
Destination/Mask    Proto   NextHop         Interface
0.0.0.0/0           Static  10.0.0.1        Vlanif10
10.0.0.0/24         Direct  10.0.0.2        Vlanif10
10.2.0.0/16         OSPF    10.0.0.1        Ten-GigabitEthernet1/0/25""",
            "log": """Dec 17 2026 22:41:09 AGG-RJ %LINK-3-UPDOWN: Interface GigabitEthernet1/0/9, changed state to down
Dec 17 2026 22:41:35 AGG-RJ %LINK-3-UPDOWN: Interface GigabitEthernet1/0/9, changed state to up
Dec 18 2026 07:00:01 AGG-RJ %SYS-5-CONFIG_I: Configured from console by admin""",
            "lldp": """Local Interface: Ten-GigabitEthernet1/0/25
Neighbor Device: 核心交换机-华为
Neighbor Interface: XGE0/0/1
Local Interface: Ten-GigabitEthernet1/0/26
Neighbor Device: 接入交换机-华三
Neighbor Interface: Ten-GigabitEthernet1/0/49""",
            "environment": """Temperature: 38
Power status: Normal
Fan status: Normal""",
            "optical": """Interface    RxPower(dBm)  TxPower(dBm)  Temperature(C)
Ten-GigabitEthernet1/0/25  -8.90  -6.40  37
Ten-GigabitEthernet1/0/26  -10.20 -6.55  38""",
            "dhcp": """DHCP server statistics:
  Discover packets received: 3210
  Offer packets sent: 3208
  Ack packets sent: 3102""",
            "stp": """Spanning tree enabled protocol rstp
Root bridge: 32768.4c1f-cc12-3401, cost 20000
Topology changes: 128, last change 3 minutes ago
GigabitEthernet1/0/9  FORWARDING  (edge port, BPDU received)
Ten-GigabitEthernet1/0/25  ROOT FORWARDING""",
            "arp": """IP ADDRESS      MAC ADDRESS     INTERFACE
10.0.0.1        001a-2b3c-4d01  Ten-GigabitEthernet1/0/25
10.0.0.3        001a-2b3c-4d03  Ten-GigabitEthernet1/0/26
Total: 2""",
            "mac": """MAC Address    VLAN    Port
001a-2b3c-4d01 10      Ten-GigabitEthernet1/0/25
001a-2b3c-4d03 10      Ten-GigabitEthernet1/0/26
Total items: 2""",
        },
        "configs": [
            """hostname AGG-RJ
vlan 10
 name MGMT
interface Vlan 10
 ip address 10.0.0.2 255.255.255.0
interface Ten-GigabitEthernet 1/0/25
 description TO-CORE
 switchport mode trunk
ip route 0.0.0.0 0.0.0.0 10.0.0.1
line vty 0 4
 login local
 transport input ssh
end""",
            """hostname AGG-RJ
vlan 10
 name MGMT
vlan 40
 name OFFICE-4F
interface Vlan 10
 ip address 10.0.0.2 255.255.255.0
interface Ten-GigabitEthernet 1/0/25
 description TO-CORE
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30,40
ip route 0.0.0.0 0.0.0.0 10.0.0.1
line vty 0 4
 login local
 transport input ssh
end""",
        ],
    },
    {
        "mock_key": "mock_h3c_acc",
        "name": "接入交换机-华三",
        "vendor": "h3c",
        "model": "S5130S-52S-EI",
        "ip": "10.0.0.3",
        "group_name": "演示环境",
        "outputs": {
            "version": """H3C Comware Software, Version 7.1.070, Release 6328
H3C S5130S-52S-EI uptime is 45 days, 11 hours, 3 minutes""",
            "cpu": """CPU Usage: 41% Max: 63%
CPU utilization for five seconds: 41%; one minute: 38%; five minutes: 35%""",
            "memory": """Memory usage: 55%
Total: 536870912 bytes, Used: 295279001 bytes""",
            "interfaces": """Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors
GE1/0/1                     up    up         5%    4%            0          0
GE1/0/2                     up    up         3%    3%            0          0
GE1/0/12                    up    up        71%   66%        15234        128
GE1/0/13                    up    up         9%    7%            0          0
GE1/0/48                    up    up        28%   25%            1          0
Ten-GigabitEthernet1/0/49   up    up        44%   47%            0          0
Vlanif10                    up    up         -     -             0          0""",
            "routes": """Total routes: 12
Destination/Mask    Proto   NextHop         Interface
0.0.0.0/0           Static  10.0.0.1        Vlanif10
10.0.0.0/24         Direct  10.0.0.3        Vlanif10""",
            "log": """Dec 18 2026 06:20:14 ACC-H3C %IFNET/4/CRC_ERROR: Interface GE1/0/12 received excessive CRC errors, check cable or duplex mismatch.
Dec 18 2026 06:25:40 ACC-H3C %IFNET/5/LINK_UPDOWN: Line protocol on interface GE1/0/12 is up.
Dec 18 2026 09:10:02 ACC-H3C %SHELL/5/LOGIN: User admin logged in from 10.0.0.100.""",
            "lldp": """Local Interface: Ten-GigabitEthernet1/0/49
Neighbor Device: 汇聚交换机-锐捷
Neighbor Interface: Ten-GigabitEthernet1/0/26
Local Interface: GE1/0/48
Neighbor Device: 核心交换机-华为
Neighbor Interface: GE0/0/3""",
            "environment": """Temperature: 44
Power 1 status: Normal
Fan 1 status: Normal""",
            "optical": """Interface    RxPower(dBm)  TxPower(dBm)  Temperature(C)
Ten-GigabitEthernet1/0/49  -9.60  -6.20  40
GE1/0/48     -29.50        -7.30         43""",
            "dhcp": """DHCP server is disabled.
DHCP relay is not configured on any interface.
Discover packets received: 842
Offer packets sent: 0""",
            "stp": """MSTID 0  Root bridge: 32768.4c1f-cc12-3401
Topology changes: 96, last change 5 minutes ago
GE1/0/12  FORWARDING   GE1/0/48  FORWARDING   Ten-GigabitEthernet1/0/49  ROOT FORWARDING""",
            "arp": """IP ADDRESS      MAC ADDRESS     INTERFACE
10.0.0.1        001a-2b3c-4d01  GE1/0/48
10.0.0.2        001a-2b3c-4d02  Ten-GigabitEthernet1/0/49
Total: 2""",
            "mac": """MAC Address    VLAN    Port
001a-2b3c-4d01 10      GE1/0/48
00e0-4c68-9a10 10      GE1/0/12
00e0-4c68-9a10 10      GE1/0/13
Total items: 3""",
        },
        "configs": [
            """sysname ACC-H3C
#
vlan 10
 description MGMT
#
interface Vlan-interface10
 ip address 10.0.0.3 255.255.255.0
#
interface GigabitEthernet1/0/12
 description TO-PC-ROOM302
 port link-mode bridge
#
ip route-static 0.0.0.0 0 10.0.0.1
#
ssh server enable
#
return""",
            """sysname ACC-H3C
#
vlan 10
 description MGMT
#
interface Vlan-interface10
 ip address 10.0.0.3 255.255.255.0
#
interface GigabitEthernet1/0/12
 description TO-PC-ROOM302
 port link-mode bridge
 duplex full
 speed 1000
#
ip route-static 0.0.0.0 0 10.0.0.1
#
ssh server enable
#
return""",
        ],
    },
]

# Console 演示设备：华为交换机经串口接入（开局/排障场景）。
# boot_log 含一处风扇告警，供开机日志捕获与规则分析演示；
# banner 为 Console 登录横幅，MockConsoleStream 登录时原样输出。
MOCK_CONSOLE_DEVICE = {
    "mock_key": "mock_console_huawei",
    "name": "Console演示交换机-华为",
    "vendor": "huawei",
    "model": "S5735-L24T4S-A",
    "ip": "10.0.0.4",
    "group_name": "演示环境",
    "connection_type": "console",
    "serial_port": "COM3（演示）",
    "baudrate": 9600,
    "data_bits": 8,
    "parity": "N",
    "stop_bits": 1,
    "username": "admin",
    "banner": """Huawei Versatile Routing Platform Software
VRP (R) software, Version 5.170 (S5735 V200R021C00SPC600)
Copyright (C) 2000-2025 HUAWEI TECH CO., LTD
Info: The max number of VTY users is 21, and the number
      of current VTY users on line is 0.""",
    "boot_log": """BIOS LOADING ...
Uncompressing VRP software ... done
Starting VRP software ...
Info: Checking file system ... ok
Warning: Fan 2 is absent or failed, please check the fan module.
Info: Loading configuration file ... done
Info: Interface GigabitEthernet0/0/1 is up
Huawei Versatile Routing Platform Software
VRP (R) software, Version 5.170 (S5735 V200R021C00SPC600)
Copyright (C) 2000-2025 HUAWEI TECH CO., LTD
Press ENTER to get started.
Username:""",
    "outputs": {
        "version": """Huawei Versatile Routing Platform Software
VRP (R) software, Version 5.170 (S5735 V200R021C00SPC600)
Copyright (C) 2000-2025 HUAWEI TECH CO., LTD
HUAWEI S5735-L24T4S-A Routing Switch uptime is 3 days, 2 hours, 14 minutes""",
        "cpu": """CPU Usage: 23% Max: 41%
CPU utilization for five seconds: 23%; one minute: 21%; five minutes: 19%""",
        "memory": """Memory Using Percentage Is: 38%
Total Memory Used Is: 407896064 bytes
Total Memory Free Is: 665719808 bytes""",
        "interfaces": """Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors
GE0/0/1                     up    up        18%   15%            0          0
GE0/0/2                     up    up         4%    3%            0          0
GE0/0/24                    down  down       0%    0%            0          0
Vlanif1                     up    up         -     -             0          0""",
        "routes": """Route Flags: R - relay, D - download to fib
Total routes: 6
Destination/Mask    Proto   Pre  Cost  Flags NextHop         Interface
0.0.0.0/0           Static  60   0     RD    10.0.0.254      Vlanif1
10.0.0.0/24         Direct  0    0     D     10.0.0.4        Vlanif1""",
        "log": """Dec 20 2026 09:12:03 CONSOLE-HW %%01FAN/4/FAN_ABSENT(l)[10201]: Fan 2 is absent or failed.
Dec 20 2026 09:13:41 CONSOLE-HW %%01SHELL/5/LOGIN(l)[10210]: User admin logged in from console.
Dec 20 2026 10:02:17 CONSOLE-HW %%01IFNET/4/LINK_STATE(l)[10218]: Interface GigabitEthernet0/0/1 has turned into UP state.""",
        "lldp": """Local Interface: GE0/0/1
Neighbor Device: 核心交换机-华为
Neighbor Interface: GE0/0/5""",
        "environment": """Temperature: 39
Power 1 status: Normal
Fan 1 status: Normal
Fan 2 status: Absent""",
        "optical": """Interface    RxPower(dBm)  TxPower(dBm)  Temperature(C)
GE0/0/1      -9.85         -6.10         36""",
        "dhcp": """DHCP server statistics:
  Discover packets received: 128
  Offer packets sent: 128
  Address pool usage: 12%""",
        "stp": """MSTID 0  Root bridge: 32768.4c1f-cc12-3401
Topology changes: 1, last change 3 days ago
GE0/0/1  FORWARDING""",
        "arp": """IP ADDRESS      MAC ADDRESS     EXPIRE(M) TYPE        INTERFACE
10.0.0.1        001a-2b3c-4d01  19        D-0         GE0/0/1
10.0.0.254      001a-2b3c-4dfe  20        D-0         GE0/0/1
Total: 2""",
        "mac": """MAC Address    VLAN    Port
001a-2b3c-4d01 1       GE0/0/1
Total items: 1""",
    },
    "configs": [
        """!Software Version V200R021C00SPC600
sysname CONSOLE-HW
#
vlan batch 1
#
interface Vlanif1
 ip address 10.0.0.4 255.255.255.0
#
interface GigabitEthernet0/0/1
 description TO-CORE
#
ip route-static 0.0.0.0 0.0.0.0 10.0.0.254
#
user-interface con 0
 authentication-mode aaa
#
return""",
        """!Software Version V200R021C00SPC600
sysname CONSOLE-HW
#
vlan batch 1 10
#
interface Vlanif1
 ip address 10.0.0.4 255.255.255.0
#
interface GigabitEthernet0/0/1
 description TO-CORE
 port link-type trunk
#
ip route-static 0.0.0.0 0.0.0.0 10.0.0.254
#
stelnet server enable
#
user-interface con 0
 authentication-mode aaa
#
return""",
    ],
}

# 流量画像：MockTransport 按“基数 + 速率 × 运行秒数”动态生成计数器，
# 两次采样差值即真实速率，演示流量监控走与真设备相同的差值计算路径。
TRAFFIC_PROFILES = {
    "mock_huawei_core": {
        "GE0/0/1": (8_200_000_000, 6_100_000_000, 12_500_000, 9_800_000, 0, 0),
        "GE0/0/2": (3_400_000_000, 3_900_000_000, 5_600_000, 6_400_000, 3, 0),
        "XGE0/0/1": (96_000_000_000, 88_000_000_000, 76_000_000, 72_000_000, 12, 1),
        "XGE0/0/2": (41_000_000_000, 38_000_000_000, 41_000_000, 36_000_000, 0, 0),
        "GE0/0/3": (1_900_000_000, 2_200_000_000, 3_500_000, 4_100_000, 0, 0),
    },
    "mock_ruijie_agg": {
        "GigabitEthernet1/0/1": (2_100_000_000, 1_800_000_000, 2_750_000, 2_375_000, 0, 0),
        "GigabitEthernet1/0/2": (1_400_000_000, 1_100_000_000, 1_875_000, 1_375_000, 2, 0),
        "Ten-GigabitEthernet1/0/25": (88_000_000_000, 95_000_000_000, 72_500_000, 76_250_000, 5, 0),
        "Ten-GigabitEthernet1/0/26": (52_000_000_000, 47_000_000_000, 50_000_000, 55_000_000, 0, 0),
    },
    "mock_console_huawei": {
        "GE0/0/1": (1_200_000_000, 980_000_000, 2_250_000, 1_875_000, 0, 0),
        "GE0/0/2": (310_000_000, 260_000_000, 500_000, 437_500, 0, 0),
    },
    "mock_h3c_acc": {
        "GE1/0/1": (620_000_000, 480_000_000, 625_000, 500_000, 0, 0),
        "GE1/0/12": (7_800_000_000, 7_200_000_000, 8_875_000, 8_250_000, 15234, 128),
        "GE1/0/13": (980_000_000, 860_000_000, 1_125_000, 875_000, 0, 0),
        "GE1/0/48": (2_900_000_000, 2_600_000_000, 3_500_000, 3_125_000, 1, 0),
        "Ten-GigabitEthernet1/0/49": (47_000_000_000, 52_000_000_000, 55_000_000, 58_750_000, 0, 0),
    },
}

MOCK_BY_KEY = {d["mock_key"]: d for d in MOCK_DEVICES}
# Console 演示设备只进索引、不进 MOCK_DEVICES（见文件头说明）
MOCK_BY_KEY[MOCK_CONSOLE_DEVICE["mock_key"]] = MOCK_CONSOLE_DEVICE


# 思科演示数据：不进 MOCK_DEVICES（不改变演示设备计数/拓扑），
# 仅供 dry-run 预演的同厂商 Mock transport 与按需播种使用（v1.9.1）。
MOCK_CISCO_DEVICE = {
    "mock_key": "mock_cisco_sw",
    "name": "接入交换机-思科（预演模拟）",
    "vendor": "cisco",
    "model": "C9300-48P",
    "ip": "10.0.0.5",
    "group_name": "演示环境",
    "outputs": {
        "version": """Cisco IOS XE Software, Version 17.09.04a
C9300-48P uptime is 30 days, 5 hours, 12 minutes""",
        "cpu": "CPU utilization for five seconds: 28%/1%; one minute: 25%; five minutes: 22%",
        "memory": "Memory usage: 44%\nTotal: 4294967296 bytes, Used: 1889785610 bytes",
        "interfaces": """Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors
GigabitEthernet1/0/1        up    up        10%   12%            0          0
GigabitEthernet1/0/2        up    up        6%    5%            0          0
Vlan10                      up    up        -     -             0          0""",
        "routes": """Total routes: 8
Destination/Mask    Proto   NextHop         Interface
0.0.0.0/0           Static  10.0.0.1        Vlan10""",
        "log": "Dec 18 2026 08:00:01 CS-SW %SYS-5-CONFIG_I: Configured from console by admin",
        "lldp": """Local Interface: GigabitEthernet1/0/1
Neighbor Device: 核心交换机-华为
Neighbor Interface: GE0/0/4""",
        "environment": "Temperature: 36\nPower status: Normal\nFan status: Normal",
        "optical": """Interface    RxPower(dBm)  TxPower(dBm)  Temperature(C)
GigabitEthernet1/0/1  -9.20         -6.50         37""",
        "dhcp": "DHCP server statistics:\n  Discover packets received: 512",
        "stp": "Spanning tree enabled protocol rstp\nTopology changes: 2",
        "arp": "IP ADDRESS      MAC ADDRESS     INTERFACE\n10.0.0.1        001a-2b3c-4d01  Vlan10\nTotal: 1",
        "mac": "MAC Address    VLAN    Port\n001a-2b3c-4d01 10      GigabitEthernet1/0/1\nTotal items: 1",
    },
    "configs": [
        """hostname CS-SW
vlan 10
 name MGMT
interface Vlan10
 ip address 10.0.0.5 255.255.255.0
interface GigabitEthernet1/0/1
 description TO-CORE
 switchport mode trunk
ip route 0.0.0.0 0.0.0.0 10.0.0.1
line vty 0 4
 login local
 transport input ssh
end""",
    ],
}
MOCK_BY_KEY[MOCK_CISCO_DEVICE["mock_key"]] = MOCK_CISCO_DEVICE

# MikroTik RouterOS 演示数据（v3.0.0）：同思科口径不进 MOCK_DEVICES
# （不改变演示设备计数/拓扑），供 dry-run 预演与按需播种使用。
# 回显按 RouterOS 7.x 高速交换机（CRS804 类）形态模拟，未真机验证。
MOCK_MIKROTIK_DEVICE = {
    "mock_key": "mock_mikrotik_crs",
    "name": "高速交换机-MikroTik（预演模拟）",
    "vendor": "mikrotik",
    "model": "CRS804",
    "ip": "10.0.0.6",
    "group_name": "演示环境",
    "outputs": {
        "version": """                   uptime: 42d7h15m3s
                  version: 7.19.4 (stable)
               build-time: 2025-08-12 10:04:21
            factory-software: 7.15.3
                 free-memory: 3584.2MiB
                total-memory: 4096.0MiB
                         cpu: ARM64
                   cpu-count: 4
               cpu-frequency: 2000MHz
                    cpu-load: 6%
              free-hdd-space: 96.4MiB
             total-hdd-space: 128.0MiB
        architecture-name: arm64
                   board-name: CRS804
                    platform: MikroTik""",
        "cpu": """ # CPU LOAD  IRQ
 0 cpu0  5%    0%
 1 cpu1  7%    0%
 2 cpu2  4%    0%
 3 cpu3  8%    0%""",
        "memory": """                   uptime: 42d7h15m3s
                  version: 7.19.4 (stable)
                 free-memory: 3584.2MiB
                total-memory: 4096.0MiB
                    cpu-load: 6%""",
        "interfaces": """Flags: D - DYNAMIC; X - DISABLED; R - RUNNING; S - SLAVE
 #    NAME            TYPE     ACTUAL-MTU  L2MTU  MAX-L2MTU  MAC-ADDRESS
 0  R bridge1         bridge       1500  1596       9216  48:A9:8A:12:34:01
 1 RS qsfp28-1-1      ether        9000  9216       9216  48:A9:8A:12:34:11
 2 RS qsfp28-1-2      ether        9000  9216       9216  48:A9:8A:12:34:12
 3 RS qsfp28-2-1      ether        9000  9216       9216  48:A9:8A:12:34:21
 4 RS qsfp28-2-2      ether        9000  9216       9216  48:A9:8A:12:34:22
 5  S ether1          ether        1500  1596       9216  48:A9:8A:12:34:31""",
        "routes": """Flags: D - DYNAMIC; A - ACTIVE; c - CONNECT, s - STATIC
 #     DST-ADDRESS       GATEWAY        DISTANCE
 0  As 0.0.0.0/0         10.0.0.254            1
 1  DAc 10.0.0.0/24       bridge1               0""",
        "log": """2026-12-24 09:12:03 system,info,account user admin logged in from 10.0.0.100 via ssh
2026-12-24 09:15:44 interface,info qsfp28-2-1 link up (speed 100G, full duplex)
2026-12-25 08:00:01 system,info router rebooted""",
        "lldp": """ # INTERFACE    MAC-ADDRESS        IDENTITY       PLATFORM  BOARD
 0 qsfp28-1-1   00:1A:2B:3C:4D:02  AGG-RJ         MikroTik  CRS504
 1 qsfp28-1-2   00:1A:2B:3C:4D:03  ACC-H3C        H3C       S5130S""",
        "environment": """ # NAME          TYPE  VALUE
 0 cpu-temperature        52C
 1 board-temperature1     41C
 2 psu1-voltage           12.1V
 3 psu2-voltage           12.0V
 4 fan1-speed             4200RPM""",
        "optical": """Flags: X - DISABLED, R - RUNNING, S - SLAVE
 #    NAME        MTU  MAC-ADDRESS        ARP     SWITCH
 0 RS qsfp28-1-1  9000 48:A9:8A:12:34:11  enabled switch1
 1 RS qsfp28-1-2  9000 48:A9:8A:12:34:12  enabled switch1
 2 RS qsfp28-2-1  9000 48:A9:8A:12:34:21  enabled switch1
 3 RS qsfp28-2-2  9000 48:A9:8A:12:34:22  enabled switch1""",
        "dhcp": """Flags: X - DISABLED, I - INVALID
 #   NAME      INTERFACE  RELAY  ADDRESS-POOL  LEASE-TIME
 0   dhcp1     bridge1           pool1         1d""",
        "stp": """Flags: X - DISABLED, R - RUNNING
 #    NAME     MTU  ACTUAL-MTU  L2MTU  MAC-ADDRESS        PROTOCOL-MODE  VLAN-FILTERING
 0  R bridge1  1500       1500   1596  48:A9:8A:12:34:01  rstp           yes""",
        "arp": """Flags: D - DYNAMIC, C - COMPLETE
 #    ADDRESS      MAC-ADDRESS        INTERFACE
 0 DC 10.0.0.1     00:1A:2B:3C:4D:01  bridge1
 1 DC 10.0.0.254   00:1A:2B:3C:4D:FE  bridge1""",
        "mac": """Flags: D - DYNAMIC, L - LOCAL
 #    MAC-ADDRESS        VID  ON-INTERFACE  BRIDGE
 0 DL 00:1A:2B:3C:4D:02  100  qsfp28-1-1    bridge1
 1 DL 00:1A:2B:3C:4D:03  100  qsfp28-1-2    bridge1""",
        # 模板外常用只读回显（MockTransport 按命令映射）
        "bridge_port": """Flags: X - DISABLED, I - INACTIVE, D - DYNAMIC,
H - HW-OFFLOAD, F - FAST-FORWARD
 #    INTERFACE   BRIDGE   HW  PVID  PRIORITY  PATH-COST  HORIZON
 0  H qsfp28-1-1  bridge1  yes    1        128         10  none
 1  H qsfp28-1-2  bridge1  yes    1        128         10  none
 2  H qsfp28-2-1  bridge1  yes    1        128         10  none
 3  H qsfp28-2-2  bridge1  yes    1        128         10  none
 4    ether1      bridge1  yes    1        128         10  none""",
        "bridge_vlan": """Flags: X - DISABLED, D - DYNAMIC
 #   BRIDGE   VLAN-IDS  CURRENT-TAGGED          CURRENT-UNTAGGED
 0   bridge1  100       qsfp28-1-1,qsfp28-1-2,qsfp28-2-1,qsfp28-2-2
 1   bridge1  200       qsfp28-1-1              """,
        "identity": """name: CRS804""",
        "ip_address": """Flags: D - DYNAMIC, X - DISABLED, I - INVALID
 #   ADDRESS         NETWORK    INTERFACE
 0   10.0.0.6/24     10.0.0.0   bridge1""",
    },
    "configs": [
        """# 2026-12-25 10:00:00 by RouterOS 7.19.4
# software id = ABCD-1234
#
# model = CRS804
/interface bridge
add name=bridge1 protocol-mode=rstp vlan-filtering=yes
/interface ethernet
set [ find default-name=qsfp28-1-1 ] l2mtu=9216 mtu=9000
set [ find default-name=qsfp28-1-2 ] l2mtu=9216 mtu=9000
set [ find default-name=qsfp28-2-1 ] l2mtu=9216 mtu=9000
set [ find default-name=qsfp28-2-2 ] l2mtu=9216 mtu=9000
/interface bridge port
add bridge=bridge1 interface=qsfp28-1-1
add bridge=bridge1 interface=qsfp28-1-2
add bridge=bridge1 interface=qsfp28-2-1
add bridge=bridge1 interface=qsfp28-2-2
/interface bridge vlan
add bridge=bridge1 tagged=qsfp28-1-1,qsfp28-1-2,qsfp28-2-1,qsfp28-2-2 vlan-ids=100
/ip address
add address=10.0.0.6/24 interface=bridge1 network=10.0.0.0
/ip route
add dst-address=0.0.0.0/0 gateway=10.0.0.254
/system identity
set name=CRS804
""",
        """# 2026-12-25 11:00:00 by RouterOS 7.19.4
# software id = ABCD-1234
#
# model = CRS804
/interface bridge
add name=bridge1 protocol-mode=rstp vlan-filtering=yes
/interface ethernet
set [ find default-name=qsfp28-1-1 ] l2mtu=9216 mtu=9000
set [ find default-name=qsfp28-1-2 ] l2mtu=9216 mtu=9000
set [ find default-name=qsfp28-2-1 ] l2mtu=9216 mtu=9000
set [ find default-name=qsfp28-2-2 ] l2mtu=9216 mtu=9000
/interface bridge port
add bridge=bridge1 interface=qsfp28-1-1
add bridge=bridge1 interface=qsfp28-1-2
add bridge=bridge1 interface=qsfp28-2-1
add bridge=bridge1 interface=qsfp28-2-2
/interface bridge vlan
add bridge=bridge1 tagged=qsfp28-1-1,qsfp28-1-2,qsfp28-2-1,qsfp28-2-2 vlan-ids=100
add bridge=bridge1 tagged=qsfp28-1-1 vlan-ids=200
/ip address
add address=10.0.0.6/24 interface=bridge1 network=10.0.0.0
/ip route
add dst-address=0.0.0.0/0 gateway=10.0.0.254
/system identity
set name=CRS804
""",
    ],
}
MOCK_BY_KEY[MOCK_MIKROTIK_DEVICE["mock_key"]] = MOCK_MIKROTIK_DEVICE
# 集群演示种子（app/targets.py）使用的 mock_key 别名，指向同一设备数据
MOCK_BY_KEY["mock_mikrotik_crs804"] = MOCK_MIKROTIK_DEVICE
TRAFFIC_PROFILES["mock_mikrotik_crs"] = {
    "qsfp28-1-1": (960_000_000_000, 880_000_000_000, 7_600_000_000,
                   7_200_000_000, 0, 0),
    "qsfp28-1-2": (410_000_000_000, 380_000_000_000, 4_100_000_000,
                   3_600_000_000, 0, 0),
    "qsfp28-2-1": (19_000_000_000, 22_000_000_000, 350_000_000,
                   410_000_000, 0, 0),
    "qsfp28-2-2": (380_000_000_000, 360_000_000_000, 3_900_000_000,
                   3_400_000_000, 0, 0),
}
TRAFFIC_PROFILES["mock_mikrotik_crs804"] = TRAFFIC_PROFILES["mock_mikrotik_crs"]
# dry-run 预演按厂商选代表 Mock 数据（隔离状态，不碰演示设备）
MOCK_KEY_BY_VENDOR = {
    "huawei": "mock_huawei_core",
    "h3c": "mock_h3c_acc",
    "ruijie": "mock_ruijie_agg",
    "cisco": "mock_cisco_sw",
    "mikrotik": "mock_mikrotik_crs",
}
