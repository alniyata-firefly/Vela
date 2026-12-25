# 安装、BPF 中转与无缝迁移

本说明适用于 [alniyata-firefly/Vela](https://github.com/alniyata-firefly/Vela) `v3.0.0` 及后续版本。安装包、服务端与客户端须核对各自的源码提交和构建清单。

## 获取安装包

优先使用[本仓库 Releases](https://github.com/alniyata-firefly/Vela/releases)。同一次构建提供 `build-manifest.json` 和 `SHA256SUMS`，下载后在同一目录核对：

```sh
sha256sum -c SHA256SUMS
# macOS 也可使用 shasum -a 256 -c SHA256SUMS
```

Windows 可使用 `Get-FileHash -Algorithm SHA256 <安装包>` 与 `SHA256SUMS` 对比。不要混用不同构建的文件与清单。

## Linux

支持 x86_64 和 ARM64。包名为 `vela-linux-<arch>-<version>-<commit8>.tar.gz`，包含：

- `vela-core`：加密组网节点，支持本地配置、管理令牌接入与 Linux 内置 BPF 中转快路径。
- `vela-cli`：运行状态查询与多实例管理。
- `vela-web`：中央管理后端与内嵌 React Web 控制台。
- `LICENSE`、`source.json`：许可、版本与源码提交信息。

仓库提供基于正式 Release 的下载与校验脚本（需 Python 3）：

```sh
bash script/install.sh --version latest --directory ./vela-installed
# Alpine 或无 Bash 环境：
python3 script/release_downloader.py --version latest --directory ./vela-installed
```

脚本只负责下载、校验并解压到空目录，不自动改动系统服务或防火墙。运行 TUN 模式需要 `/dev/net/tun` 与对应网络权限。

## Windows、macOS 与 Android

| 平台 | 安装方法 |
| --- | --- |
| Windows x64 | 使用同一构建的 `vela-gui` NSIS `.exe` 或 `.msi`（内嵌 Core） |
| macOS Intel / Apple Silicon | 选择对应架构的 DMG；默认构建使用 ad-hoc 签名，Developer ID 签名由工作流参数控制 |
| Android ARM64 | 安装本仓库签名的 `vela-gui-<version>-adapted-<commit8>-arm64.apk` |

Android 继续沿用原应用 ID `com.kkrainbow.easytier.adapted` 及原有签名密钥，因此旧版定制 EasyTier Android 客户端**无需卸载重装**，可直接保留运行或覆盖升级。

## 启动管理服务

`vela-web` 已内嵌 React 控制台，无需额外部署前端静态服务：

```sh
mkdir -p ./vela-data
./vela-web \
  --db ./vela-data/et.db \
  --api-server-addr 127.0.0.1 \
  --api-server-port 11211 \
  --config-server-port 22020 \
  --advertised-config-server-url udp://vpn.example.com:22020
```

全新数据库初始账号为 `admin/admin` 和 `user/user`，首次登录后请立即修改密码；已有 `et.db` 保留原账号与全部配置。

| 入口 | 默认值与用途 |
| --- | --- |
| Web 与 REST API | TCP 11211；建议通过反向代理提供 HTTPS 访问 |
| 管理通道 | UDP 22020（默认同时监听 IPv4 / IPv6）；Web HTTPS 反代不会自动转发 UDP 管理通道 |
| 网内 VPN 数据 | 由实例 `listeners` 决定，与 Web / 管理端口独立 |
| Core 管理 RPC | 由 `--rpc-portal` 指定，仅建议监听本机受控地址 |

## Linux 内置 BPF 中转快路径

`vela-core` 内置纯 Rust ELF 加载器与 `SYS_bpf` / RTNETLINK 挂载引擎，无需外部 `libbpf`、`bpffs` 挂载或独立守护进程，用于降低 Linux 中转节点的加密 UDP 帧转发开销（对端无感知，支持 IPv4 / IPv6 双栈）：

| 模式（`--bpf-relay-mode` / `ET_BPF_RELAY_MODE` / TOML `flags.bpf_relay_mode`） | 行为 |
| --- | --- |
| `auto`（默认） | 优先挂载 L2 `TC-BPF`（`clsact` ingress `bpf_redirect`），兼容标准物理网卡、VLAN、Bond、Bridge 与 `CHECKSUM_PARTIAL`；无权限或不支持时无感回退 L4 用户态 |
| `xdp` | 优先尝试 L1 Native `XDP_DRV`，驱动不支持（如 `-EOPNOTSUPP`）或运行期 Watchdog 检测到 `XDP_REDIRECT` 静默黑洞时自动降级并自愈至 L2 `TC-BPF` |
| `tc` | 强制仅使用 L2 `TC-BPF` |
| `off` | 禁用 BPF 快路径，全部走 L4 用户态转发 |

- 非 Linux 平台（Windows / macOS / Android / iOS）及无 `CAP_BPF` / `CAP_NET_ADMIN` 权限的容器自动跳过挂载并回退至 L4 用户态。
- 收到 `SIGTERM` / `SIGINT` 优雅退出时自动卸载已挂载的 TC / XDP 过滤器，不留残留。

## 从旧版定制 EasyTier 无缝迁移

`Vela v3.0.0` 在线层协议、Noise_NN / Noise_NK 管理信道握手 prologue、SQLite `et.db` 表结构、环境变量（`ET_*`）与 Android `applicationId` 上均保持向后兼容，可按以下顺序平滑滚动升级：

1. **备份并原地升级控制台**：停止旧 `easytier-web`、备份 `et.db`，将 systemd `ExecStart` 切换为 `vela-web` 并指向原 `et.db` 路径即可自动完成增量迁移，既有账号、Noise_NK 控制器身份、设备令牌、中心网络与 ACL 完整保留。
2. **滚动升级 Linux 中转与站点节点**：将 `easytier-core` / `easytier-cli` 替换为 `vela-core` / `vela-cli`（原有 TOML 配置文件、`ET_*` 环境变量与启动参数完全兼容）；升级后的中转节点默认通过 `auto` TC-BPF 透明加速旧版与新版对端之间的加密 UDP 转发。
3. **移动端与边缘节点**：现有已安装的 Android / iOS 与旧版 `easytier-core` 客户端**无需重装**即可继续直连 `vela-web` 并正常组网互通，后续按需替换即可。
