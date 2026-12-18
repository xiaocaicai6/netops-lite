"""演示模式模拟设备数据：3 台设备，含真实感回显与预置异常。

预置异常（巡检应能检出）：
- 核心交换机-华为：CPU 87%（警告）、GE0/0/24 接口 down、日志含 error
- 接入交换机-华三：GE1/0/12 入方向错包 15234（严重）
- 汇聚交换机-锐捷：基本正常，日志有一条链路 down 记录
拓扑：核心-华为 — 汇聚-锐捷 — 接入-华三，另核心与接入有一条直连备份链路。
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
    "mock_h3c_acc": {
        "GE1/0/1": (620_000_000, 480_000_000, 625_000, 500_000, 0, 0),
        "GE1/0/12": (7_800_000_000, 7_200_000_000, 8_875_000, 8_250_000, 15234, 128),
        "GE1/0/13": (980_000_000, 860_000_000, 1_125_000, 875_000, 0, 0),
        "GE1/0/48": (2_900_000_000, 2_600_000_000, 3_500_000, 3_125_000, 1, 0),
        "Ten-GigabitEthernet1/0/49": (47_000_000_000, 52_000_000_000, 55_000_000, 58_750_000, 0, 0),
    },
}

MOCK_BY_KEY = {d["mock_key"]: d for d in MOCK_DEVICES}
