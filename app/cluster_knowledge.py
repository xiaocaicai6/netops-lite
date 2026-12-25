"""AI 算力集群内置知识（v3.0.0）：四台 DGX Spark 组网与大模型部署参考。

素材来源：用户四机组网方案（DGX-Spark.md）与 2026-12-23
Qwen3.5-397B-A17B-NVFP4 部署增补（同硬件社区实测整理）。
全部条目为**社区实测快照、非 NVIDIA 官方 turnkey 方案**：镜像、
补丁与内核路径迭代很快，数值只作量级与判据参考，实际部署以
本机验收结果为准。

定位：给模型参考的事实与判据知识，不是任务配方/行为脚本。
条目只写原理、判据、已知坑与验证方法；具体怎么做由接入的
大模型结合当前目标画像与现场回显判断，平台只做薄 harness
与审批护栏（见 docs/ARCHITECTURE.md）。

字段口径：BUILTIN_CLUSTER_KNOWLEDGE 每条为语义字段 dict
（title/category/phenomenon/root_cause/impact/solution/
commands/verification/tags/device_type）。kb_entries 表没有
root_cause/solution/commands/tags 列，seed 时映射到现有列：
root_cause+tags → feature，solution+commands → resolution，
快照声明 → evidence，status='published' + published_at
与 knowledge.publish_entry 的入库口径一致。source 固定
'builtin-v300'（knowledge.SOURCES 之外，故 seed 直写表，
不走 create_entry 的来源校验），按 title+source 幂等去重：
已存在（含用户已忽略/编辑过的）一律跳过，绝不覆盖。
"""
from __future__ import annotations

from . import db
from .knowledge import _clean, signature_for

BUILTIN_SOURCE = "builtin-v300"

_SNAPSHOT = ("社区实测快照（2026-12-23 整理，源自四机组网方案与 "
             "Qwen3.5-397B NVFP4 部署增补），非官方 turnkey；"
             "镜像/补丁/模型 revision 须钉死版本，以本机验收为准。")

BUILTIN_CLUSTER_KNOWLEDGE = [
    {
        "title": "DGX Spark 四机组网拓扑与双路径 RoCE 原理",
        "category": "AI集群组网",
        "device_type": "DGX Spark GB10 ConnectX-7",
        "phenomenon": "四台 DGX Spark（GB10，128GB 统一内存/台）经一台高速以太网"
                      "交换机组成 TP=4 推理集群；200G 链路实测只有约一半带宽，"
                      "或集合通信走了管理网/TCP 慢得离谱。",
        "root_cause": "ConnectX-7 在 GB10 上以 Socket Direct 挂在两条独立 "
                      "PCIe Gen5 x4 链路上，一个物理口映射成两个逻辑接口"
                      "（如 enp1s0f0np0 与 enP2p1s0f0np0），每条路径约 "
                      "100Gb/s；200G 链路要两条路径同时跑流量才跑得满，"
                      "100G 链路只用路径 A 即可。两逻辑接口分属两个子网"
                      "（如 10.20.1.0/24 与 10.20.2.0/24），上层通信库才能"
                      "分别寻址两条路径。四台合计 512GB 是各节点独立统一"
                      "内存之和，不是共享大显存；Head 节点同样出一张 GPU "
                      "参与 TP=4 计算。高速网（fabric）与 RJ45 管理网物理"
                      "分离：推理/RDMA 独占 fabric，SSH/下载/API 走管理网。",
        "impact": "只用一条路径 ≈ 只用一半带宽；NCCL 回退 TCP 时 AllReduce "
                  "可差数倍（社区四机实测 256MB AllReduce：TCP 回退约 "
                  "4.0GB/s，双 rail RoCE 约 22.9GB/s，约 5.7 倍）。",
        "solution": "判据与要点：四台用同一个物理口接交换机（接口名以 "
                    "ibdev2netdev 显示 Up 的那组为准，不要抄名字；插物理口 2 "
                    "时接口名与 RDMA 设备名整体变化）。四台用户名一致、"
                    "DGX OS/驱动/固件版本对齐（一台落后会悄悄拖慢整组且"
                    "不报错）。DGX OS 默认开机未检测到线缆会把 ConnectX-7 "
                    "断电移除，先插好 QSFP 线再开机；QSFP 拉环朝上插到底，"
                    "插反表现为无线缆。100G 方案完全可用：官方示例中同一"
                    "模型 100G 与 200G 生成速度接近，200G 优势主要在长提示词"
                    "读取（约快 13%）与模型文件分发。",
        "commands": [
            "ibdev2netdev   # 所插物理口两个逻辑接口均应为 (Up)",
            "ip -br addr   # 两接口各有一个 fabric 子网 IP，状态 UP",
        ],
        "verification": "每台 ibdev2netdev 见 rocep1s0f0→enp1s0f0np0 (Up) 与 "
                        "roceP2p1s0f0→enP2p1s0f0np0 (Up)（口号按实际）；"
                        "双路径带宽用 ib_write_bw 条目判据核对。",
        "tags": ["DGX Spark", "RoCE", "ConnectX-7", "双路径", "Socket Direct", "TP=4"],
    },
    {
        "title": "集群交换机配置要点：硬件卸载桥、巨帧与 FEC",
        "category": "AI集群组网",
        "device_type": "MikroTik CRS804 CRS812 CRS504 高速以太网交换机",
        "phenomenon": "链路 Up 但吞吐低、巨帧 ping 不通、rx-fcs-error 持续增长，"
                      "或 200G 口只协商到 100G。",
        "root_cause": "交换机侧核心三件事：一个硬件卸载的二层桥 + 巨帧 + "
                      "链路速率/FEC 确认。MikroTik CRS 系列芯片只有一个桥能"
                      "硬件卸载，四个集群口不在同一个桥（或桥没走硬件转发）"
                      "性能严重下降。节点侧 MTU 9000 时交换机 L2MTU 须更大"
                      "（如 9500，通用口径 ≥9216）。100G 口默认 auto 不开 "
                      "FEC，链路能 Up 但损坏部分报文（rx-fcs-error 增长）；"
                      "200G 自动协商 RS-FEC。100G QSFP28 线插进 400G 口只"
                      "协商 100G，是 200G 方案跑 100G 的第一排查项。",
        "impact": "桥未硬件卸载、巨帧不通或 FEC 缺失都会让 RoCE 性能异常或"
                  "静默丢包，且表面看链路是 Up 的。",
        "solution": "判据：四口同桥且带 H（hardware offloaded）标志；端口 "
                    "L2MTU 9500（>节点 9000）；逐口 monitor 见 link-ok 且 "
                    "rate 达标称（200Gbps/100Gbps）。CRS804/812（200G）保持"
                    "自动协商开启。CRS504（100G）须手动开 RS-FEC "
                    "（fec-mode=fec91）；链路起不来才手动锁速。改 "
                    "l2mtu/fec 会让链路重启几秒，这类改动应在模型服务"
                    "启动之前完成。其他品牌同理：四口同二层桥/VLAN 并确认"
                    "硬件转发、巨帧 ≥9216、速率与 FEC 状态正常、支持 "
                    "RoCEv2 透传，具体命令查厂商手册。",
        "commands": [
            "/interface/bridge/add name=bridge1",
            "/interface/bridge/port/add bridge=bridge1 interface=qsfp56-dd-1-1  # 四口同桥，端口名以实际为准",
            "/interface/ethernet/set [find name~\"qsfp56-dd-\"] l2mtu=9500",
            "/interface/ethernet/monitor qsfp56-dd-1-1 once   # status: link-ok, rate 达标称",
            "/interface/bridge/port/print   # 四口均带 H 标志",
            "# 100G CRS504 另需：/interface/ethernet/set [find name~\"qsfp28-.-1\"] fec-mode=fec91",
        ],
        "verification": "桥端口 H 标志齐、逐口速率达标称、巨帧 ping 全矩阵通"
                        "（见 netplan/ARP 条目），rx-fcs-error 不增长。",
        "tags": ["交换机", "bridge", "L2MTU", "巨帧", "FEC", "fec91", "MikroTik"],
    },
    {
        "title": "PFC/ECN 无损网络何时需要、怎么判",
        "category": "AI集群组网",
        "device_type": "RoCEv2 fabric PFC ECN QoS",
        "phenomenon": "推理时并发跑 rsync 大模型/接存储，生成速度被拖慢 10% 以上；"
                      "或配了 PFC 后一拥塞四台全被暂停。",
        "root_cause": "RoCEv2 的无损增强（PFC 暂停 + ECN 标记降速）是可选"
                      "进阶：fabric 只跑推理流量时模型服务流量远低于链路"
                      "速率（官方实测单用户每节点仅几 Gb/s），纯推理网可只开"
                      "巨帧不配 PFC。同一张高速网边推理边大流量传输时才建议"
                      "配。社区实测 RoCE 性能异常多与 PFC/ECN 缺失或配错"
                      "有关。配套关系：DSCP 26（RoCE 数据）→队列 3、DSCP 48"
                      "（拥塞通知 CNP）→队列 6；队列 3 开 PFC（缓冲 10% 暂停、"
                      "5% 恢复）与 ECN 先标记降速、PFC 兜底；节点侧 "
                      "mlnx_qos 设 trust=dscp、PFC 仅 priority 3，且容器内 "
                      "NCCL_IB_TC=106（DSCP 26 左移两位的 104 + ECN 位 2）"
                      "把 RDMA 流量打进同一队列，缺一环标记就落不进无损队列。",
        "impact": "配错 PFC（如无动态缓冲机型暂停阈值过高）可能一拥塞暂停"
                  "全部四台；rsync 等 TCP 大流量走默认队列即可，不要给它"
                  "打无损标记。",
        "solution": "判据：纯推理 fabric 不配 PFC 是可接受配置，不要把缺 "
                    "PFC 当故障；混跑大传输且推理被拖慢时再配。CRS504 这类"
                    "无动态缓冲机型 PFC 暂停阈值保持 ≤25%。节点侧 QoS 不"
                    "持久，官方做法是开机 oneshot 服务（fabric-qos，"
                    "mlnx_qos + ethtool -A 关 pause 自协商）在 docker 之前"
                    "执行。交换机侧命令以 MikroTik 官方 DGX Spark 指南为准，"
                    "其他品牌按 DSCP→队列/PFC/ECN 同口径映射。",
        "commands": [
            "mlnx_qos -i enp1s0f0np0   # Priority trust state: dscp，PFC 段 enabled 0 0 0 1 0 0 0 0",
            "mlnx_qos -i enp1s0f0np0 --trust=dscp --pfc=0,0,0,1,0,0,0,0",
            "ethtool -A enp1s0f0np0 rx off tx off",
            "# 容器环境变量配套：NCCL_IB_TC=106",
        ],
        "verification": "mlnx_qos 显示 trust=dscp 且 PFC 仅 priority 3 enabled；"
                        "交换机队列 3 PFC/ECN 生效；混跑传输时推理速度"
                        "不再被拖慢 >10%，且无全网暂停。",
        "tags": ["PFC", "ECN", "无损网络", "DSCP", "NCCL_IB_TC", "mlnx_qos"],
    },
    {
        "title": "节点网络配置：netplan 静态 IP 与 ARP 参数",
        "category": "AI集群组网",
        "device_type": "DGX Spark netplan NetworkManager",
        "phenomenon": "IP 配了但 RoCE 把包发错路径、重启后 IP 漂到另一个逻辑接口、"
                      "NCCL 找不到 RoCE 设备，或巨帧 ping 某几对不通。",
        "root_cause": "两个逻辑接口共享一根线，系统可能替另一条路径的 IP "
                      "应答 ARP，RoCEv2 就会发错路径；官方要求 "
                      "arp_ignore=1（只应答目标 IP 确实配在收包接口上的 ARP）"
                      "与 arp_announce=2（发 ARP 选用与目标同子网的源地址）。"
                      "用 NetworkManager 配时 profile 必须绑定接口名"
                      "（connection.interface-name），否则重启后 profile 可能"
                      "漂到同口另一个逻辑接口。netplan 与 nmcli 二选一，别混用。",
        "impact": "ARP 应答错位或 profile 漂移表现为时通时不通、单路径有"
                  "流量、集合通信初始化挂起，排查成本高。",
        "solution": "参考形态：/etc/netplan/40-cx7.yaml 给两逻辑接口各配"
                    "一个 fabric 子网静态 IP 与 mtu 9000（如路径 A "
                    "10.20.1.1x/24、路径 B 10.20.2.1x/24），文件权限 600；"
                    "/etc/sysctl.d/99-fabric.conf 写 arp_ignore/arp_announce "
                    "两项。接口名以 ibdev2netdev 的 Up 项为准。SSH 全网状"
                    "免密用统一普通用户 + sudo（DGX OS 默认禁 root SSH，"
                    "不要开 root），顺带验证 fabric 连通。",
        "commands": [
            "sudo chmod 600 /etc/netplan/40-cx7.yaml && sudo netplan apply",
            "sudo sysctl --system   # net.ipv4.conf.all.arp_ignore=1 / arp_announce=2",
            "sudo ethtool enp1s0f0np0 | grep -E \"Speed|Link detected\"   # 200G 方案 200000Mb/s",
            "ping -c 3 -M do -s 8972 10.20.1.12   # 巨帧满包，8972=9000-28；两子网×其余三台全矩阵",
            "ssh spark@10.20.1.12 hostname   # 任意一台免密返回主机名",
        ],
        "verification": "每台两接口 IP/MTU 正确、ethtool 速率达标称、巨帧 "
                        "ping 全矩阵（每台 6 个目标）全通——一对通不代表全通，"
                        "任一失败说明路径上某处 MTU 未到 9000。",
        "tags": ["netplan", "ARP", "arp_ignore", "MTU 9000", "巨帧 ping", "SSH 免密"],
    },
    {
        "title": "ib_write_bw 双路径打流验证标准",
        "category": "AI集群验证",
        "device_type": "RDMA RoCEv2 ib_write_bw GID",
        "phenomenon": "链路协商 200G 但推理慢；或 ib_write_bw 只有一条路径有流量、"
                      "实测只有十几 Gb/s。",
        "root_cause": "常见根因分三类：只用了一条逻辑路径（约一半带宽）；"
                      "RoCEv2 GID 索引四台不一致（集合通信初始化挂起）；"
                      "ConnectX-7 固件功耗限制（已有公开案例协商 200G 实测"
                      "约 13Gbps，升级固件后复测）。GID 索引以 show_gids 中"
                      "版本 v2、地址为对应接口 IPv4 的行为准（常见为 3，"
                      "以实际输出为准），四台必须一致。",
        "impact": "网络层没验过就上模型，慢/挂的原因会被误判到模型与框架上。",
        "solution": "判据：单条路径接近其线速（约 95–100Gb/s；社区 100G "
                    "链路实测 97.6–98.0Gb/s 作量级参考）；200G 方案双路径"
                    "同时打流合计接近 200Gb/s（官方 PFC 压测双接口合计约 "
                    "196Gb/s）。只有一条路径有流量即判只用一半带宽，查两个 "
                    "RDMA 设备是否都参与测试与后续 NCCL 配置。建议 12 个"
                    "节点对（四台两两×双向抽测）跑过再上线。打流参数 -q 4 "
                    "多队列、-F --report_gbits，两条路径各一个端口并行。",
        "commands": [
            "show_gids   # 记 v2 + 接口 IPv4 行的 INDEX，四台一致",
            "ib_write_bw -d rocep1s0f0 -x <GID索引> -F --report_gbits -q 4 -p 18601 &",
            "ib_write_bw -d roceP2p1s0f0 -x <GID索引> -F --report_gbits -q 4 -p 18602 &",
            "ib_write_bw -d rocep1s0f0 -x <GID索引> -F --report_gbits -q 4 -p 18601 10.20.1.11",
        ],
        "verification": "单路径 95–100Gb/s 量级、双路径合计接近线速；"
                        "协商达标但实测十几 Gb/s 时优先查固件功耗限制。",
        "tags": ["ib_write_bw", "RDMA", "GID", "带宽验证", "RoCEv2"],
    },
    {
        "title": "NCCL/Gloo 环境变量总表（双 rail RoCE）",
        "category": "AI集群部署",
        "device_type": "NCCL Gloo vLLM SGLang 容器",
        "phenomenon": "服务能起但速度极慢，日志显示集合通信走 Socket/TCP 或管理口；"
                      "Gloo connectFullMesh 失败；200G 链路只有约 100G 吞吐。",
        "root_cause": "不显式指定 RDMA 设备与带外握手接口时，NCCL/Gloo 可能"
                      "回退 TCP 或走管理网，高速网发挥不出来。只设 NCCL 不设 "
                      "Gloo 是社区确认过的坑。双路径合并依赖新版 NCCL 的 "
                      "NCCL_IB_MERGE_NICS，不支持时用 QPS 均衡方案替代。",
        "impact": "TCP 回退与双 rail RoCE 的 AllReduce 差距社区实测约 5.7 倍；"
                  "单设备配置在 200G 链路上只用一半带宽。",
        "solution": "推理容器统一注入（数值据 MikroTik 官方指南与 GPUStack "
                    "四机实测）：VLLM_HOST_IP=本机 fabric IP（路径 A）；"
                    "NCCL_IB_HCA=rocep1s0f0,roceP2p1s0f0（双设备；100G "
                    "方案只填 rocep1s0f0 即可跑满）；NCCL_IB_MERGE_NICS=1；"
                    "NCCL_IB_TC=106（落入无损队列 3，见 PFC/ECN 条目）；"
                    "NCCL_IB_GID_INDEX=<show_gids 查到的索引>；"
                    "NCCL_SOCKET_IFNAME=enp1s0f0np0；"
                    "GLOO_SOCKET_IFNAME=enp1s0f0np0；排障期 NCCL_DEBUG=INFO。"
                    "MERGE_NICS 不支持时改 NCCL_IB_QPS_PER_CONNECTION=4 + "
                    "NCCL_IB_SPLIT_DATA_ON_QPS=1。容器形态参考：--gpus all "
                    "--network host --ipc=host，RDMA 设备透传（--privileged "
                    "或 --device=/dev/infiniband --cap-add=IPC_LOCK 自行验证）。",
        "commands": [
            "NCCL_IB_HCA=rocep1s0f0,roceP2p1s0f0 NCCL_IB_MERGE_NICS=1 NCCL_IB_TC=106",
            "NCCL_SOCKET_IFNAME=enp1s0f0np0 GLOO_SOCKET_IFNAME=enp1s0f0np0 NCCL_DEBUG=INFO",
            "# 日志判据：NCCL 初始化显示走 IB/RoCE 设备而非 Socket/TCP",
        ],
        "verification": "NCCL_DEBUG=INFO 日志确认走 IB/RoCE 双设备；"
                        "AllReduce/生成速度与 ib_write_bw 判据量级一致，"
                        "不是 TCP 回退量级。",
        "tags": ["NCCL", "Gloo", "NCCL_IB_HCA", "MERGE_NICS", "环境变量", "TCP 回退"],
    },
    {
        "title": "Qwen3.5-397B-A17B NVFP4 内存账与磁盘余量",
        "category": "AI集群部署",
        "device_type": "Qwen3.5-397B-A17B-NVFP4 DGX Spark",
        "phenomenon": "四机 TP=4 能否装下 397B NVFP4、每台还剩多少给 KV cache，"
                      "以及启动 OOM/worker 被杀。",
        "root_cause": "NVFP4 权重约 233–244GB（以实际仓库文件总字节为准），"
                      "TP=4 每台约 61GB；每台 128GB 统一内存还要扣系统占用、"
                      "KV cache、激活与 NCCL 缓冲，统一内存上权重加载+内核 "
                      "JIT 编译峰值可能吃爆。真正的风险不在内存账而在 SM121 "
                      "内核路径（见硬坑条目）。262K 是模型上下文上限，不等于"
                      "四机日常可用配置；长上下文 KV 占用显著（每 token KV "
                      "≈ 2×层数×KV头数×头维度×精度字节数，按 config.json 代入）。",
        "impact": "内存账本身可行；OOM 多来自利用率/上下文/并发起步过高、"
                  "无关常驻进程抢同一块统一内存，或服务期间边推理边 "
                  "pull/rsync 抢内存带宽（社区实测单流 79→58.8 tok/s）。",
        "solution": "判据与余量：每台磁盘预留 ≥350GB（权重+镜像+补丁/缓存+"
                    "回滚余量）；四台权重文件数与总字节必须一致，同步走"
                    "高速网，服务运行期间不边推理边 rsync/pull 镜像。"
                    "首次启动上下文先 32K、并发先 ≤8，稳定后逐步加到 "
                    "64K/128K。每台 64GB swap 作防 OOM killer 兜底（正常"
                    "服务不应被用到）；停掉无关容器/服务。SGLang 实测 "
                    "mem_fraction_static=0.80；vLLM 路线 gpu-memory-"
                    "utilization 社区经验 0.70 起步、0.85 触发 OOM、0.79 "
                    "稳定，不建议 0.9 以上。GB10 是 aarch64+sm_121+CUDA 13，"
                    "不要裸机 pip 装推理框架，用为 Spark 预构建的镜像，"
                    "四台同 tag/同 digest、提前拉好。",
        "commands": [
            "find /data/models/<模型目录> -type f | wc -l   # 四台一致",
            "du -sb /data/models/<模型目录>   # 四台总字节一致",
            "free -h   # 盯 MemAvailable（统一内存看整机余量）",
        ],
        "verification": "四台文件数/总字节一致；加载后每台 MemAvailable "
                        "有余量、swap 未被正常服务占用；上下文/并发阶梯"
                        "放大时不 OOM、不崩 rank。",
        "tags": ["NVFP4", "Qwen3.5-397B", "内存账", "KV cache", "swap", "OOM"],
    },
    {
        "title": "SGLang 四机已验证配置（Qwen3.5-397B NVFP4 首选路线）",
        "category": "AI集群部署",
        "device_type": "SGLang DGX Spark SM121",
        "phenomenon": "同镜像直接起却复现不了社区实测结果，或后端组合选错崩溃/"
                      "输出垃圾。",
        "root_cause": "已验证组合带运行时补丁，未带补丁直接起同镜像不等于"
                      "复现该结果。补丁含 cute/mma 的 sm_120a+sm_121a "
                      "admissible_archs、cutlass_moe.py 的 a_map/c_map "
                      "zero-init 与 topk_weights mask、modelopt_quant 的 "
                      "EP-aware input_scale slicing、moe_wna16 的 qzeros EP "
                      "remapping（实测作者仓库 vroomfondel/dgxarley）。"
                      "fp4_gemm_backend 的 flashinfer_cutlass 是 FP4 dense "
                      "GEMM 后端，不要与会崩的 flashinfer_cutlass MoE runner "
                      "混淆。",
        "impact": "补丁/后端不对齐时表现为崩溃、静默垃圾输出或虚假高吞吐，"
                  "且 tok/s 数字本身看不出来（见硬坑与测速条目）。",
        "solution": "已验证组合（NVIDIA 开发者论坛四机实测）：镜像 "
                    "scitrera/dgx-spark-sglang:0.5.10；模型 "
                    "nvidia/Qwen3.5-397B-A17B-NVFP4；tp=4、pp=1、nnodes=4、"
                    "quantization=modelopt_fp4；mem_fraction_static=0.80。"
                    "性能最优 EP=1 配置（n=8 峰值 102.0 tok/s，社区实测）："
                    "moe_runner_backend=cutlass、attention_backend=triton、"
                    "fp4_gemm_backend=flashinfer_cutlass、"
                    "disable_cuda_graph=false、ep_size=1、tp_size=4。"
                    "落地判据：补丁固定到具体 commit，四台同一份启动脚本、"
                    "同一镜像 digest，不要四台各拉 latest；记录驱动/固件/"
                    "镜像/模型 revision。EP=4 仅在需给同机腾内存共置其他"
                    "模型时考虑（实测慢 3–7%），其最优组合见硬坑条目。",
        "commands": [
            "# 配置要点（YAML 形态）：moe_runner_backend: cutlass / attention_backend: triton",
            "# fp4_gemm_backend: flashinfer_cutlass / disable_cuda_graph: false / ep_size: 1 / tp_size: 4",
        ],
        "verification": "内容正确性固定题逐条人工看输出（见验收条目）通过后，"
                        "再看并发阶梯吞吐；只看 tok/s 不算验证通过。",
        "tags": ["SGLang", "NVFP4", "SM121", "cutlass", "EP=1", "CUDA Graph"],
    },
    {
        "title": "三条硬坑：eager 塌缩、并发超 graph、EP4 illegal instruction",
        "category": "AI集群部署",
        "device_type": "SGLang SM121 CUDA Graph EP",
        "phenomenon": "输出塌缩成单个 token（常见为 !）却测出 142–156 tok/s "
                      "虚假高吞吐；或并发 n≥4 后随机一个 rank 被 "
                      "illegal instruction 杀掉。",
        "root_cause": "三条均为 SM121 内核路径的已实测硬约束：(1) eager 模式下 "
                      "cutlass_moe_fp4 路径 8/8 输出塌缩成单个 token；"
                      "(2) 并发超过 CUDA Graph 覆盖范围时，超出的 decode "
                      "step 回落 eager，进入垃圾输出区；(3) EP=4 + "
                      "flashinfer_cutlass MoE runner 组合 12/12 在 SM121 "
                      "触发 illegal instruction。",
        "impact": "坑的共同点是静默错误：服务不报错、吞吐数字甚至更好看，"
                  "只看 tok/s 会把垃圾输出当成功。",
        "solution": "判据：disable_cuda_graph=false（Graph 必须开）；"
                    "max_running_requests ≤ cuda_graph_max_bs（如 graph "
                    "上限 8 则并发封顶 8，要更高并发先把 cuda_graph_max_bs "
                    "提到目标 batch 以上）；EP=4 时禁用 flashinfer_cutlass "
                    "MoE runner，EP=1 为默认首选。确需 EP=4 的实测最优组合"
                    "（n=8 峰值 98.5 tok/s）：moe_runner_backend=triton、"
                    "attention_backend=flashinfer、fp4_gemm_backend="
                    "flashinfer_cutlass、disable_cuda_graph=false、"
                    "disable_piecewise_cuda_graph=false、cuda_graph_max_bs=8、"
                    "ep_size=4、tp_size=4。出现单 token 重复、整段 !、所有"
                    "请求 tok/s 完全相同，直接判失败，不看吞吐数字。",
        "commands": [
            "# 判据核对：disable_cuda_graph=false 且 max_running_requests <= cuda_graph_max_bs",
            "# EP=4 时 moe_runner_backend 不得为 flashinfer_cutlass",
        ],
        "verification": "并发阶梯 n=1→4→8 每档跑满数分钟，输出内容逐条正常、"
                        "无 rank 崩溃；固定题内容正确性通过。",
        "tags": ["eager 塌缩", "CUDA Graph", "illegal instruction", "EP=4", "SM121", "硬坑"],
    },
    {
        "title": "vLLM 备选路线与限制（397B NVFP4）",
        "category": "AI集群部署",
        "device_type": "vLLM DGX Spark Marlin NVFP4",
        "phenomenon": "vLLM 四机能跑 397B NVFP4 但单流慢、长上下文崩溃，或旧镜像"
                      "加载直接报架构不支持。",
        "root_cause": "另一组四机 GB10 实测（CRS804、200Gb/s/节点、MTU 9000、"
                      "RDMA 独立子网）vLLM TP=4 跑通同模型：关键环境变量 "
                      "VLLM_TEST_FORCE_FP8_MARLIN=1 强制 NVFP4 权重走 "
                      "Marlin，默认内核当时不支持该路径；CUDA Graph 因统一"
                      "内存预分配放不下而关闭（--enforce-eager）。原组网方案的 "
                      "scitrera/dgx-spark-vllm:0.13.0-t4 不要用于 Qwen3.5："
                      "版本太旧，识别不了 qwen3_5_moe 架构。",
        "impact": "当前证据下 vLLM 路线速度、长上下文稳定性和 graph 支持都"
                  "不如 SGLang 路线：单流约 16.7–16.8 tok/s（128–8K prompt"
                  "区间，社区实测）、上下文 128K + FP8 KV cache；8K prompt "
                  "+ 512 以上输出组合出现引擎崩溃。",
        "solution": "定位为对照/备选：目标是尽快把 397B 跑起来用，优先 "
                    "SGLang EP=1 路线；目标是 vLLM 生态则接受单流约 17 "
                    "tok/s 量级与长上下文崩溃风险。vLLM 通用判据沿用组网"
                    "方案：多机显式 distributed-executor-backend=ray、"
                    "disable-custom-all-reduce、模型四台可见且一致、"
                    "gpu-memory-utilization 0.70 起步、max-model-len 先 "
                    "32K。保留 Qwen3-235B-A22B FP8 作为稳妥回退模型"
                    "（权重约 235GB、TP=4 每台约 59GB，余量健康）。两条"
                    "路线都是社区实测而非官方 turnkey，镜像/补丁/模型 "
                    "revision 全部钉死。",
        "commands": [
            "VLLM_TEST_FORCE_FP8_MARLIN=1   # vLLM 路线强制 Marlin 内核路径",
            "# 日志判据：权重分片加载 100% → NCCL 走 RoCE → KV cache 分配 → Application startup complete",
        ],
        "verification": "curl /v1/models 与 chat/completions 内容正常；"
                        "长 prompt（8K+）与长输出组合单独测，不只测短问答。",
        "tags": ["vLLM", "Marlin", "NVFP4", "qwen3_5_moe", "enforce-eager", "备选路线"],
    },
    {
        "title": "集群验收判据顺序：网络→探针→加载→内容→并发→长上下文",
        "category": "AI集群验证",
        "device_type": "DGX Spark 集群验收",
        "phenomenon": "模型能加载、tok/s 好看，但实际输出是垃圾；或故障定位时"
                      "网络/镜像/内核/并发问题互相混淆。",
        "root_cause": "SM121 内核路径选错会崩、会静默输出垃圾、或测出虚假"
                      "高吞吐，验收只看吞吐必然漏判；网络层未验时慢与挂会"
                      "被误判到模型层。验收的判据顺序本质是逐层排除变量："
                      "每层判据不过，上一层的数字没有解释力。",
        "impact": "跳层验收的典型后果：花数小时下 397B 权重才发现镜像加载"
                  "不了，或把 eager 塌缩的虚假吞吐当基线。",
        "solution": "判据链（每层不过不进下一层）：网络层——巨帧 ping 全"
                    "矩阵、双路径 ib_write_bw 接近线速、NCCL 日志确认走 "
                    "RoCE 非 TCP；探针层——单机同架构小模型验证镜像能加载、"
                    "走哪条内核，此层失败不下载 397B 权重；加载层——四台同"
                    "镜像 digest、同补丁 commit、同启动参数，记录驱动/固件/"
                    "镜像/模型 revision；内容层——固定 10 题（含中文、代码、"
                    "长推理）逐条人工看输出，单 token 重复/整段 !/各请求 "
                    "tok/s 完全相同即判失败；并发层——n=1→4→8 每档跑满数"
                    "分钟且 max_running_requests ≤ cuda_graph_max_bs；"
                    "长上下文层——32K→64K→128K 分别测首 token 延迟、生成"
                    "速度、是否崩 rank，长 prompt 单独测；基线层——预热后"
                    "记录单流 tok/s、n=8 聚合 tok/s、首 token 延迟、每台 "
                    "MemAvailable，换镜像/补丁用同一组题复测。",
        "commands": [
            "curl http://<Head管理网IP>:8000/v1/models",
            "curl http://<Head管理网IP>:8000/v1/chat/completions -H \"Content-Type: application/json\" -d '{\"model\":\"<服务名>\",\"messages\":[{\"role\":\"user\",\"content\":\"你好，请用一句话介绍你自己。\"}],\"max_tokens\":100}'",
        ],
        "verification": "七层判据逐层有记录（数值+内容样本）；API 只暴露内网，"
                        "不要把 8000/6379 映射到公网，多人共用加 api-key。",
        "tags": ["验收", "内容正确性", "并发阶梯", "长上下文", "小模型探针", "基线"],
    },
    {
        "title": "测速 sanity：预热、usage 计数与防假吞吐",
        "category": "AI集群验证",
        "device_type": "推理测速 tok/s 基准",
        "phenomenon": "测出的 tok/s 与体感不符、冷机数据当基线、或垃圾输出测出"
                      "异常高吞吐。",
        "root_cause": "冷启动后有实测约 30% 性能惩罚，跑过几百 token 真实流量"
                      "才进稳态，闲置久了还会衰减；数流式 chunk 数在投机解码/"
                      "合批下严重少报 token；eager 塌缩等静默错误会产出"
                      "142–156 tok/s 的虚假高吞吐。服务期间 docker pull/解压/"
                      "rsync 抢统一内存带宽也会污染测速。",
        "impact": "假基线会让后续换镜像/补丁的对比全部失真，容量规划按峰值"
                  "做会高估常态。",
        "solution": "判据与口径：先预热再测；token 数用响应 usage."
                    "completion_tokens 除以耗时，不数 chunk；固定 prompt/"
                    "固定采样参数脚本或 vllm bench serve，报均值做容量规划、"
                    "不拿峰值当常态；测速同时抽查输出内容，内容异常时吞吐"
                    "数字作废。参考量级（特定模型/配置的社区实测，不可直接"
                    "外推）：四机 TP4 MoE 大模型单流数十 tok/s、十几路并发"
                    "聚合数百 tok/s 为已验证区间；397B NVFP4 SGLang EP=1 "
                    "n=8 峰值 102.0 tok/s、vLLM 单流约 16.7–16.8 tok/s。"
                    "基线记录须带模型/上下文/并发/镜像与补丁版本。",
        "commands": [
            "# 吞吐 = usage.completion_tokens / 耗时（秒），不要数流式 chunk",
            "free -h   # 测速时同步记录每台 MemAvailable",
        ],
        "verification": "预热后同题复测数值稳定；内容抽查正常；基线含"
                        "模型/上下文/并发/版本四要素可复现。",
        "tags": ["测速", "tok/s", "预热", "usage", "假吞吐", "基线"],
    },
]


def _entry_fields(item: dict) -> dict:
    """语义字段 → kb_entries 列（脱敏截断口径与 knowledge._clean 一致）。"""
    tags = "、".join(str(t) for t in item.get("tags") or [])
    feature = item.get("root_cause") or ""
    if tags:
        feature = f"{feature}\n标签：{tags}"
    commands = [str(c) for c in item.get("commands") or []]
    resolution = item.get("solution") or ""
    if commands:
        resolution = resolution + "\n参考命令/判据：\n" + "\n".join(commands)
    return {
        "title": _clean("title", item.get("title")),
        "category": _clean("category", item.get("category")),
        "device_type": _clean("device_type", item.get("device_type")),
        "phenomenon": _clean("phenomenon", item.get("phenomenon")),
        "feature": _clean("feature", feature),
        "impact": _clean("impact", item.get("impact")),
        "resolution": _clean("resolution", resolution),
        "verification": _clean("verification", item.get("verification")),
        "evidence": _clean("evidence", _SNAPSHOT),
    }


def seed_builtin_knowledge(username: str = "") -> dict:
    """幂等注入内置集群知识：按 title+source='builtin-v300' 去重。

    已存在条目（含用户编辑/忽略过的）跳过不覆盖；新条目直接以
    published 入库（published_at 置当前时间，与 publish_entry
    口径一致），可被 knowledge.search_entries / kb.search 检索
    并被 Agent 引用，来源明示为 builtin-v300。
    返回 {created, skipped, total}。可重复调用，启动时调用安全。
    """
    created = skipped = 0
    now = db.now_iso()
    for item in BUILTIN_CLUSTER_KNOWLEDGE:
        fields = _entry_fields(item)
        existing = db.query_one(
            "SELECT id FROM kb_entries WHERE title=? AND source=?",
            (fields["title"], BUILTIN_SOURCE))
        if existing:
            skipped += 1
            continue
        sig = signature_for(fields["category"],
                            fields["feature"] or fields["phenomenon"])
        db.execute(
            "INSERT INTO kb_entries(title, source, status, signature,"
            " category, device_id, device_name, device_type,"
            " phenomenon, feature, impact, resolution, verification,"
            " evidence, question, answer, inspection_id, occurrences,"
            " last_seen_at, created_at, updated_at, published_at)"
            " VALUES (?, ?, 'published', ?, ?, NULL, '', ?, ?, ?, ?,"
            " ?, ?, ?, '', '', NULL, 1, ?, ?, ?, ?)",
            (fields["title"], BUILTIN_SOURCE, sig, fields["category"],
             fields["device_type"], fields["phenomenon"],
             fields["feature"], fields["impact"], fields["resolution"],
             fields["verification"], fields["evidence"],
             now, now, now, now))
        created += 1
    if created:
        db.audit(username, "知识注入",
                 f"内置集群知识（{BUILTIN_SOURCE}）注入 {created} 条"
                 f"（已存在跳过 {skipped} 条）")
    return {"created": created, "skipped": skipped,
            "total": len(BUILTIN_CLUSTER_KNOWLEDGE)}
