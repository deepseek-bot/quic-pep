# quic-pep

面向高延迟、高丢包、乱序及双栈不对称网络环境的透明 **TCP-over-QUIC** 性能增强代理（PEP）中继，使用 Rust 编写，支持 **Linux TPROXY 透明代理**、**原生 IPv6 源地址透传**、**双栈动态聚合与条带化**，以及针对嵌入式路由器（如 ARM64 OpenWrt / ImmortalWrt 512 MB RAM）的内存与流控深度优化。

---

## 核心特性

### 1. 透明代理与原生 IPv6 透传
- **TPROXY 接入**：客户端通过 `IP_TRANSPARENT` / `IPV6_TRANSPARENT` 监听本地端口，直接承接路由器 `nftables` 透明转发的 IPv4/IPv6 TCP 流量，LAN 侧默认 `512 KiB` TCP 缓冲区以防慢速/暂停终端拖垮路由内存。
- **原生 IPv6 源地址保留**：TCP-over-QUIC 0-RTT 流头携带客户端真实 IPv6 源地址，服务端通过 `IPV6_TRANSPARENT` 以原始源地址发起出站连接，并由 `--allow-v6-prefix` 强制白名单校验，防止越权源地址伪造。
- **TLS 证书自动热重载**：服务端每 60 秒检测证书文件 `mtime`，续期后无需重启即可无缝生效。

### 2. 双栈调度、单流条带化与非对称穿透
- **运行模式**：支持 `--mode failover`（IPv4 主备切换）与 `--mode dual-active`（IPv4 + IPv6 持续双活聚合，支持 `--v4-conns` / `--v6-conns` 多连接池，1–6 条）。
- **对称健康感知**：心跳通过 `CTRL_PONG_STATS` 回传服务端实测下行丢包率与发送速率，结合 `acked_bytes` 实现单向黑洞软隔离，避免健康链路被黑洞链路拖累。
- **动态单流条带化（`--stripe`）**：
  - 仅在单流传输超过 `256 KiB` 时激活双路条带聚合，短连接（网页/API/SSH/交互流）零分片开销直走主路；多条大流并发时自动让路，保持单流单路低乱序。
  - **JIT `unsent` 水位帽**：将各链路在 Quinn `SendBuffer` 中的未发队列限制在约 `45 ms` 线速预算（`256 KiB–2 MiB`），显著缓解 IPv4/IPv6 RTT 差值过大引起的锯齿和队头阻塞（默认允许最大 `400 ms` 跨链路 RTT 差）。
  - **零拷贝救援环**：副路维护动态 `3–12 MiB` 引用计数 `Bytes` 缓存环，遇高丢包或副路黑洞时向主路发起推测性重传救援。
  - **双层乱序内存预算**：单流 `8 / 32 MiB`、进程级全局 `16 / 48 MiB` 乱序重排上限，防止高并发下嵌入式路由器 OOM。
- **非对称 IPv4 穿透（`--asym-v4`）**：针对运营商晚高峰 IPv4 UDP 出境黑洞但下行畅通的链路，自动切入 **IPv6 上行（16 字节 `PEPA` PSK 鉴权封装）+ IPv4 原生下行**，支持 180 秒确认式 Make-Before-Break 端口轮换与指数退避直连恢复探测。
- **零字节开销可选混淆（`--obfs`）**：由 32 字节 PSK 派生 2048 字节密钥流并混入每包尾部 4 字节 AEAD Tag，消除明文 QUIC v1 包头与 Initial 指纹，零额外字节开销（机密性与完整性仍由 QUIC TLS 1.3 提供）。

### 3. 深度定制 `quinn-proto` 拥塞控制与流控（`patches/quinn-proto-0.11.19.patch`）
基于 `quinn-proto 0.11.19` 以独立补丁维护以下传输层改进：
- **平稳化 BBR 与精确 Pacing**：8-RTT 周期增益、10-RTT `MinMax` 带宽滤波、`1.00×` 精确 Pacer（消除过发造成的浅队列丢包与 Cubic 抢占失衡），以及排队延迟抬头时提前退出 `ProbeUP`。
- **RFC 8985 / RACK 动态乱序容忍**：通过伪丢包检测自动激活基于发送时间的乱序窗口，避免跨路由抖动或乱序网络将正常乱序包误判为拥塞丢包。
- **隧道内 L4.5 QoS**：控制心跳流（`PRIO_CTRL = 100`）> 交互小流（前 `256 KiB`，`PRIO_INTERACTIVE = 10`）> 大流量下载（`PRIO_BULK = 0`），并在 `quinn-proto` 中为高优流提供独占 `send_window` 预留与 FIFO 唤醒，避免网页/握手/SSH 被满载下载饿死。
- **连接背压感知的单流接收窗自调**：初始单流接收窗 `2 MiB`（保障温启动零停顿），越过 `2 MiB` 死区后平滑爬升至 `min(16 MiB, receive_window / 6)`；当连接可用窗口 `conn_avail < 50%` 时触发背压限窗与 `1 MiB` 快速 `MAX_DATA` 刷新，并强制 `MAX_STREAM_DATA` 严格满足 RFC 9000 单调性，防止多条慢速/暂停流耗尽 `MAX_DATA` 引发死锁。
- **延迟感知上行限速（`UplinkLimiter`）**：客户端全局 `2–500 Mbps` 动态 AIMD 令牌桶，隔离蜂窝/宽带上行 Bufferbloat；`< 256 KiB` 交互小流直接旁路记账，不等待大流量令牌桶。
- **硬件密码套件优先**：基于 `aws-lc-rs` 优先协商 `TLS13_AES_128_GCM_SHA256`，充分利用 ARMv8（如 Cortex-A53 `AES`/`PMULL`）与 x86_64 `AES-NI` 硬件加速。

---

## 仓库结构

```text
.
├── Cargo.toml
├── .github/workflows/build.yml        # 双架构发布构建、单测与 bbr-sim 仿真 CI
├── patches/
│   └── quinn-proto-0.11.19.patch      # quinn-proto 0.11.19 传输层定制补丁
├── src/
│   ├── main.rs                        # CLI 参数解析与入口
│   ├── client.rs                      # 客户端连接池、双栈调度、心跳与 nft 生命周期管理
│   ├── server.rs                      # 服务端接入、PSK 鉴权、证书热重载与透明出站
│   ├── proto.rs                       # 协议帧编解码、QoS 优先级、传输参数与转发循环
│   ├── stripe.rs                      # 单流多路条带化、JIT 水位控制、乱序重排与救援环
│   ├── asym.rs                        # 非对称 IPv4（IPv6-Up PEPA / IPv4-Down）封装层
│   ├── obfs.rs                        # 可选零开销 UDP 报文混淆层
│   ├── uplink.rs                      # 延迟感知全局上行 AIMD 令牌桶
│   └── sock.rs                        # TPROXY / UDP 缓冲区与 TCP 参数调优
└── tools/
    └── bbr-sim/                       # 虚拟时间 QUIC 瓶颈/丢包/乱序/Cubic 共存仿真器
```

---

## 构建方式

### 方式一：GitHub Actions 云构建（推荐）
推送到 `main` 或手动触发 `.github/workflows/build.yml` 会自动完成：
1. 下载 `quinn-proto 0.11.19` 并应用 `patches/quinn-proto-0.11.19.patch`；
2. 运行 `quinn-proto` 与 `quic-pep` Release 单元测试；
3. 交叉编译并产出两个目标二进制及 `SHA256SUMS.txt`：
   - `quic-pep-x86_64-unknown-linux-gnu`（Linux x86_64 服务端 / 测试端）
   - `quic-pep-aarch64-unknown-linux-musl`（静态链接 ARM64 Cortex-A53 路由器端）
4. 并行编译运行 `tools/bbr-sim` 虚拟时间拥塞控制仿真套件。

### 方式二：本地从源码构建
需要 Rust 1.85+、`curl`、`tar`、`patch`：

```bash
# 1. 拉取并打补丁到 quinn-proto 0.11.19
curl -fsSL "https://static.crates.io/crates/quinn-proto/quinn-proto-0.11.19.crate" \
  | tar -xz -C patches
patch -p1 -d patches/quinn-proto-0.11.19 < patches/quinn-proto-0.11.19.patch

# 2. 在 Cargo.toml 末尾声明本地补丁覆盖（勿提交临时修改）
cat >> Cargo.toml <<'EOF'

[patch.crates-io]
quinn-proto = { path = "patches/quinn-proto-0.11.19" }
EOF

# 3. 锁定版本、运行测试并构建
cargo generate-lockfile
cargo update -p quinn-proto --precise 0.11.19
cargo test --release --manifest-path patches/quinn-proto-0.11.19/Cargo.toml
cargo test --release
cargo build --release
```

---

## 快速开始

### 1. 生成 32 字节预共享密钥（PSK）
PSK 文件内容为 **64 位十六进制字符**（32 字节），服务端与客户端共用：

```bash
openssl rand -hex 32 > /etc/quic-pep/psk.hex
chmod 600 /etc/quic-pep/psk.hex
```

### 2. 推荐系统内核参数（服务端与路由器客户端）
`quic-pep` 默认申请 `8 MiB` UDP 收发缓冲区：

```bash
cat > /etc/sysctl.d/99-quic-pep.conf <<'EOF'
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
EOF
sysctl --system
```

### 3. 启动服务端（Linux VPS）
若需透明透传原生 IPv6 源地址，服务端进程需具备 `CAP_NET_ADMIN` 权限，并配置相应的 IPv6 策略路由将 `--allow-v6-prefix` 回程流量引回本机/隧道接口：

```bash
quic-pep server \
  --listen "[::]:52816" \
  --cert /etc/quic-pep/fullchain.pem \
  --key /etc/quic-pep/privkey.pem \
  --psk-file /etc/quic-pep/psk.hex \
  --allow-v6-prefix "2001:db8:100::/56" \
  --obfs
```

### 4. 启动客户端（Linux 路由器 / 网关）
客户端需具备 `CAP_NET_ADMIN` 权限以启用 `IP_TRANSPARENT` / `IPV6_TRANSPARENT`：

```bash
quic-pep client \
  --sni example.com \
  --primary 198.51.100.10 \
  --fallback 2001:db8::10 \
  --ports 52816 \
  --psk-file /etc/quic-pep/psk.hex \
  --tproxy-v4 127.0.0.1:52817 \
  --tproxy-v6 "[::1]:52818" \
  --nft-script /usr/libexec/quic-pep-nft.sh \
  --mode dual-active \
  --obfs \
  --asym-v4 \
  --stripe \
  --v4-conns 1 \
  --v6-conns 1
```

> 说明：`--nft-script` 在至少一条 QUIC 隧道就绪时会被调用 `enable`，在全部隧道失联或进程退出时被调用 `disable`，用于在网关上自动挂接/摘除 TPROXY 规则。

---

## 命令行参数

### `quic-pep server`

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--listen` | `[::]:52816` | UDP 监听地址（双栈 `[::]` 推荐） |
| `--cert` | 必填 | PEM 格式 TLS 证书链路径（支持每 60s 热重载） |
| `--key` | 必填 | PEM 格式 TLS 私钥路径 |
| `--psk-file` | 必填 | 64 字符 hex 编码的 32 字节 PSK 文件路径 |
| `--allow-v6-prefix` | `2001:db8::/64` | 允许透明透传的客户端原生 IPv6 源前缀（CIDR） |
| `--obfs` | `false` | 启用基于 PSK 的零开销 UDP 报文混淆（需与客户端一致） |

### `quic-pep client`

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--sni` | 必填 | QUIC TLS 握手使用的 SNI 域名 |
| `--primary` | 必填 | 服务端 IPv4 地址 |
| `--fallback` | 必填 | 服务端 IPv6 地址 |
| `--ports` | `52816` | 服务端 UDP 端口列表（逗号分隔，用于端口轮询/回退） |
| `--psk-file` | 必填 | 64 字符 hex 编码的 32 字节 PSK 文件路径 |
| `--tproxy-v4` | `127.0.0.1:52817` | IPv4 TCP TPROXY 本地监听地址 |
| `--tproxy-v6` | `[::1]:52818` | IPv6 TCP TPROXY 本地监听地址 |
| `--nft-script` | 无 | 可选的规则生命周期钩子脚本（接收 `enable` / `disable` 参数） |
| `--mode` | `failover` | 调度模式：`failover`（主备）或 `dual-active`（双栈聚合） |
| `--obfs` | `false` | 启用 UDP 报文混淆（需与服务端一致） |
| `--asym-v4` | `false` | 启用非对称 IPv4 穿透（IPv6 上行 `PEPA` + IPv4 下行） |
| `--stripe` | `false` | 启用单大流动态双路条带化聚合 |
| `--v4-conns` | `1` | IPv4 侧并行 QUIC 连接数（范围 `1..=6`） |
| `--v6-conns` | `1` | IPv6 侧并行 QUIC 连接数（范围 `1..=6`） |
| `--primary-probe-secs` | `900` | `failover` 模式下主链路回切探测间隔（秒） |
| `--backoff-init-secs` | `60` | 故障退避初始间隔（秒） |
| `--backoff-max-secs` | `3600` | 故障退避最大间隔（秒） |
| `--ramp-secs` | `120` | `dual-active` 链路恢复后的权重爬坡窗口（秒） |
| `--probe-init-secs` | `20` | `dual-active` 失活链路重连探测初始间隔（秒） |
| `--probe-max-secs` | `300` | `dual-active` 失活链路重连探测最大间隔（秒） |

### 环境变量

| 变量 | 作用端 | 说明 |
| :--- | :--- | :--- |
| `QUIC_PEP_STRIPE_MAX_RTT_DIFF_MS` | 服务端 | 覆盖条带化允许的最大跨链路 RTT 差值（默认 `400.0` ms） |
| `QUIC_PEP_ASYM_ROTATE_SECS` | 客户端 | 覆盖 `--asym-v4` 端口轮换周期（秒） |
| `QUIC_PEP_ASYM_DIRECT_PROBE_SECS` | 客户端 | 覆盖 `--asym-v4` 恢复直连 IPv4 的探测间隔（秒） |
| `QUIC_PEP_TEST_CA` | 客户端 | 仅用于离线/测试环境：加载自定义自签 PEM CA 证书验证服务端 |

---

## 验证与仿真

### 1. 虚拟时间拥塞控制仿真（`tools/bbr-sim`）
`tools/bbr-sim` 直接驱动真实 `quinn-proto` 状态机在虚拟时间中对比多个 BBR/Cubic 变体（浅缓冲丢包、队列延迟、与 Cubic 公平共存、突发带宽跌落、RTT 阶跃、高丢包与大乱序）：

```bash
cd tools/bbr-sim
./setup.sh ../../patches/quinn-proto-0.11.19.patch
./target/release/bbr-sim suite=all
```

### 2. 真实内核隔离验证
实际发布变更建议在隔离的 Linux `netns` + `tc netem/tbf` 环境下分层回归：
- **标准层**：单/双栈基线、跨栈大 RTT 差条带聚合、与 Cubic 共存、冷/温启动与高优交互抢占；
- **压力层**：随机/波动丢包、大乱序、双向 ACK 丢包、单/双向黑洞恢复、多流并发队头阻塞与浅队列审计；
- **边缘层**：混合暂停流 `MAX_DATA` 背压死锁、TCP 双向半关闭、边界载荷尺寸、`--obfs + --asym-v4 + --stripe` 组合与错 PSK 拒绝、`MTU=1280`/PTB 黑洞、高并发连接风暴 FD 零泄漏、`SIGKILL` 中途崩溃自愈及非法 IPv6 前缀拦截隔离。
