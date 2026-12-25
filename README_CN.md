# Vela · 自建加密组网与集中控制平台

<p align="center"><img src="assets/brand/vela.svg" width="80" height="80" alt="Vela 三点星帆标识"/></p>

面向自建多站点与多终端互联的加密 Mesh 组网平台（原 EasyTier 下游适配分支升级重命名），提供 Linux `vela-core` / `vela-cli` / 内嵌 React 控制台的 `vela-web` 服务端，以及内嵌 Core 的 Windows / macOS / Android 客户端。

[![构建与打包](https://github.com/alniyata-firefly/Vela/actions/workflows/packages.yml/badge.svg)](https://github.com/alniyata-firefly/Vela/actions/workflows/packages.yml)
[![源码检查](https://github.com/alniyata-firefly/Vela/actions/workflows/checks.yml/badge.svg)](https://github.com/alniyata-firefly/Vela/actions/workflows/checks.yml)
[![LGPL-3.0](https://img.shields.io/github/license/alniyata-firefly/Vela)](LICENSE)

[简体中文](README.md) | [English](README_EN.md)

[下载与发行](https://github.com/alniyata-firefly/Vela/releases) · [构建记录](https://github.com/alniyata-firefly/Vela/actions/workflows/packages.yml) · [安装与接入](docs/installation.md) · [问题反馈](https://github.com/alniyata-firefly/Vela/issues)

## 核心特性

- **Linux 内置 XDP / TC-BPF 中转快路径**：纯 Rust ELF 加载器 + `SYS_bpf` / RTNETLINK 挂载（零 `libbpf` / `bpffs` 外部依赖），支持 `auto`（L2 TC-BPF）、`xdp`（L1 Native `XDP_DRV` 失败自动回退 L2 TC-BPF）、`tc`、`off` 四档策略，内置静默黑洞 Watchdog 自动自愈，非 Linux 或无特权环境自动无感回退用户态；实测可将中转节点用户态 CPU 从满载降至近 0%。
- **中央管理控制台**：设备注册、管理访问令牌、Noise_NK 控制器身份校验、集中网络与成员管理、设备级 ACL、服务端实时日志与资源观测，以及节点确认的配置下发状态。
- **毛玻璃悬浮式 React 界面**：基于 React 19 + TypeScript + Vite，采用现代扁平毛玻璃悬浮式布局、浅色 / 跟随系统 / 暗色三段式主题切换、圆角非填充按钮、简体中文 / 英文国际化、HarmonyOS Sans SC 与 Inter 字体，以及三点星帆（Vela）品牌标识。
- **双栈与多路径**：每对节点独立择优 IPv6 / IPv4，支持上联网卡自动识别或手动指定、动态 PMTU 探测、MSS 钳制与可调 UDP FEC 抗丢包；支持 Zstd / LZO 压缩复用优化与多实例运行。
- **独立组网与无缝兼容**：完整保留本地 TOML 配置与 CLI 组网；线层协议、Noise 管理握手、数据库结构与 Android 应用 ID 均向后兼容，可从旧版定制 EasyTier 平滑滚动升级，移动端无需重新安装。

具体配置与兼容边界见[中央组网与配置下发](docs/central-network-connectivity.md)、[上联网卡策略](docs/uplink-interface-policy.md)及[安装与接入](docs/installation.md)。

## 界面预览

以下截图来自 `v3.0.0` React 控制台，使用匿名 RFC 5737 示例数据：

| 控制台概览（浅色） | 控制台概览（暗色） |
| --- | --- |
| ![控制台概览浅色](docs/images/console/overview.png) | ![控制台概览暗色](docs/images/console/overview-dark.png) |
| 网络管理 | 登录入口 |
| ![网络管理](docs/images/console/networks.png) | ![登录入口](docs/images/console/login.png) |

## 下载与安装

当前源码版本为 **3.0.0**。各次构建对应的源码提交、文件摘要与验证结果随产物提供。

| 平台 | 本仓库打包内容 |
| --- | --- |
| Linux x86_64 / ARM64 | 静态 musl `vela-core`、`vela-cli`、内嵌 React 页面的 `vela-web`，`.tar.gz` |
| Windows x64 | 内嵌 Core 的 `vela-gui`，NSIS / MSI 安装包 |
| macOS Intel / Apple Silicon | 内嵌 Core 的 `vela-gui`，DMG / 应用归档 |
| Android ARM64 | 内嵌 Core 的已签名 APK（保持原 `applicationId` 与签名支持覆盖升级） |
| Web | React 静态资源包；需配合本仓库管理后端 |

优先从[本仓库 Releases](https://github.com/alniyata-firefly/Vela/releases)获取正式发行包，下载后核对同一产物集的 `SHA256SUMS` 与 `build-manifest.json`。详细安装、BPF 中转启用与从旧版 EasyTier 无缝迁移步骤见[安装与接入](docs/installation.md)。

## 接入中央管理

1. 部署 `vela-web`，打开管理控制台（已内嵌前端页面）。
2. 在控制台签发**设备管理访问令牌**。
3. 客户端填写管理服务器地址与令牌，或运行：

```sh
sudo ./vela-core --config-server 'udp://vpn.example.com:22020/YOUR_DEVICE_TOKEN'
```

4. 在控制台核对设备在线后，将其加入目标网络并确认配置已应用。

`vpn.example.com` 和 `YOUR_DEVICE_TOKEN` 为占位值。Web HTTP 端口、管理通道端口和网内数据端口相互独立；Web 的 HTTPS 反向代理不会自动转发 UDP 管理连接。

## 本地独立组网与 BPF 中转

两端使用相同的网络名和密钥并分配不冲突的虚拟地址（Linux 中转节点默认启用 `--bpf-relay-mode auto`，可通过 `--bpf-relay-mode xdp|tc|auto|off` 或 `ET_BPF_RELAY_MODE` 调整）：

```sh
# 节点 A / 中转节点（自动启用内置 BPF 中转快路径）
sudo ./vela-core --network-name example-net --network-secret CHANGE_ME \
  --ipv4 10.144.144.1 --rpc-portal 127.0.0.1:15888 --listeners udp://0.0.0.0:11010

# 节点 B
sudo ./vela-core --network-name example-net --network-secret CHANGE_ME \
  --ipv4 10.144.144.2 --rpc-portal 127.0.0.1:15888 --peers udp://node-a.example.com:11010
```

使用 `./vela-cli peer`、`./vela-cli route`、`./vela-cli stats` 查看运行状态；多实例可通过 `./vela-cli --help` 指定实例标识。

## 开发与构建

构建使用 Rust 1.95、Node.js 22、pnpm 10.12.4，按仓库锁文件安装依赖。平台 SDK、签名和打包由 `.github/workflows/` 与 `ci/` 定义。

- [文档索引](docs/README.md)
- [GitHub Actions 与签名配置](docs/github-actions.md)
- [贡献与本地验证](CONTRIBUTING_zh.md)
- [React Web](vela-web/frontend/README.md) / [React GUI](vela-gui/README.md)
- [Core 架构](docs/core-architecture.md)

活动界面位于 `vela-web/frontend` 和 `vela-gui/src/react`；`vela-web/frontend-lib` 提供共享协议类型与配置转换。BPF 中转源码位于 `vela/bpf/`，可通过 `scripts/build-bpf.sh` 重新编译预置字节码。旧上游工作流归档于 [`.github/upstream-workflows`](.github/upstream-workflows/README.md)，不会作为活动工作流执行。

## 项目来源与许可

本项目衍生自 **[EasyTier/EasyTier](https://github.com/EasyTier/EasyTier)**（记录基线 [`8b7f1f0196edb5b580829ed5f135050fb5853478`](https://github.com/EasyTier/EasyTier/commit/8b7f1f0196edb5b580829ed5f135050fb5853478)，2026-10-05，版本 2.7.0），保留核心通信协议、原生集成及其贡献历史，并在此基础上独立演进中央管理、内置 Linux XDP/TC-BPF 中转卸载、双栈与上联策略、FEC/PMTU/压缩优化及 React 控制台；版本号独立维护。

代码继续遵循 **[GNU LGPL v3](LICENSE)**，保留原始许可证、版权与作者信息。HarmonyOS Sans SC 与 Inter 分别保留[鸿蒙字体许可](vela-web/frontend/public/fonts/LICENSE-HarmonyOS-Sans.txt)与 [SIL OFL 1.1](vela-web/frontend/public/fonts/LICENSE-Inter-GoogleFonts.txt)，详见[字体来源清单](vela-web/frontend/public/fonts/provenance.json)。
