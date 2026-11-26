# MUSE_PROXY_ROUTER_V2_WINDIVERT_INTEGRATION

日期：2026-10-14。范围：候选源码集成、独立构建、离线/Mock、回环协议测试及非捕获原生检查。未部署。

| 字段 | 结果 |
|---|---|
| BUILD | PASS，Release，0 警告 / 0 错误 |
| TESTS | PASS，263/263；另有独立 WPF 启动退出、Xray 配置和 WinDivert 非捕获辅助函数检查 |
| CAPTURE_ADAPTER | PASS（源码和 Mock）；真实适配器授权入口默认拒绝 |
| CONNECT_TUNNEL | PASS（回环 HTTP CONNECT、TLS、WebSocket、SSE、半关闭、RST、超时） |
| XRAY_HTTP_INBOUND | PASS（127.0.0.1:20808 HTTP 配置及 Xray 原生 run -test）；未在本轮验证真实出口 |
| PROCESS_RULES | PASS（四条已有规则的离线匹配） |
| DIRECT_RULES | PASS（未匹配、停用规则及局域网/回环排除） |
| LOOP_PREVENTION | PASS（离线规则、组件名称及上游地址排除） |
| WINDOWS_SECURITY | PARTIAL：候选 EXE/WPF/DLL 纯辅助函数可执行，既有驱动签名及只读资格通过；真实 WinDivertOpen 未测试 |
| NETWORK_UNCHANGED | PASS：路由、DNS、网卡、系统代理前后差异均为 0；基线进程 PID 与启动时间保留 |
| REAL_CAPTURE | NOT_TESTED |
| BLOCKERS | 真实捕获未授权；实际进程接管、驱动句柄生命周期和捕获状态下独立恢复仍待受控验收 |
| OWNER_NEXT_ACTION | 单独授权有时限、受保护的真实 WinDivert 捕获测试；本轮不执行 |

## 技术基线与修改

基线为原版 `backups/ipv4-release-20261012-065139/release-source`，没有采用原版根目录中的历史 IPv6 实现。

1. 迁入 Core/Capture 独立命名空间：Native、PacketCapture、FlowTracker、RuleSnapshot、Router、ConnectTunnel、Configuration、NetworkDiagnostics、CoreFaultInfo、CoreFaultJournal、DataplaneHealth、RoutingBoundary、BoundedLogBuffer，以及测试依赖的 ApplicationDiscovery、NetworkObservation。
2. CaptureConfiguration 将 V2 规则转换为原版捕获规则，实际传输入口为 127.0.0.1:20808。旧配置中的 10808 仍作为兼容字段/外部代理观察，不作为新捕获中继出口。默认 ChatGPT.exe、codex.exe、chrome.exe、已有 codex-code-mode-host.exe；sandbox service 不按名称自动纳入。
3. V2 自有 Xray 入站从 SOCKS 改为 HTTP，134 SOCKS 上游和 DPAPI 凭据机制保留。健康探测及保留的 sing-box 20808 候选链路同步使用 HTTP；10808 旧链路定义保留。没有修改正在运行的 Xray/v2rayN 配置。
4. WinDivertProvider 适配既有 IntegratedSession：Xray 先启动，捕获后启动；反序停止。未授权、无独立恢复证明或管理员资格时，在创建监听和捕获句柄前拒绝，且在 Xray 启动前预检。
5. Native.WinDivertOpen 私有 P/Invoke 后端强制添加 NO_INSTALL（0x0010）。现有驱动须已 Running、驱动和 DLL 哈希须匹配，不提供安装、启动服务、重载驱动的功能。NO_INSTALL 官方说明：https://reqrypt.org/windivert-doc.html 。本轮没有调用 WinDivertOpen。
6. 与原版共享 Global\MuseProxyRouterP0.CaptureLease.v2 互斥租约。专属线程持有/释放，防止 async 延续线程引发 Mutex 释放错误；测试使用独立 Local fixture 名称，不占生产捕获租约。
7. 保留 P0 核心异常持久化、回调隔离、单连接故障隔离、FAULTED 清理和人工恢复逻辑。捕获适配器增加独立恢复失效/超时监视及代际核对，防止旧监视任务清理新一代资源。运行态监视的真实捕获组合尚未验证。
8. CaptureSafetySession/Factory 接通原有独立恢复框架。新增 ProcessOnly 清单：WinDivert 路线不声明任何 TUN、路由或 DNS 变更，出现外部网络漂移时拒绝网络撤销。既有 TUN 恢复源码保留。
9. WPF 保留原界面，统一进程分流启停入口，独立 Xray 按钮隐藏；默认没有真实捕获授权，启动只显示 BLOCKED。真实受保护生命周期需在下一轮测试入口显式授权；本轮没有把独立恢复任务注册到生产宿主机。
10. WinDivert.dll 与许可文件随标准构建目录保留；不复制 SYS、不安装驱动、不使用替代加载方式。

完整修改清单：`artifacts/windivert-source-changes.json`。源快照及迁移文件哈希：`artifacts/windivert-migration-provenance.json`。无可用 Git HEAD，使用文件 SHA-256 记录构建身份。

## 测试证据

- `artifacts/windivert-tests.json` / `.log`：既有 V2 139 项 + 新增集成 19 项 + 迁移测试 105 项 = 263/263。
- 迁移：P0 26/26、生命周期 23/23、规则快照 7/7、进程逻辑 9/9、IPv4-only 9/9、中继协议 31/31。所有 native 捕获开关均关闭，Router 注入 Mock 捕获句柄。TLS 使用本地 fixture 证书，不涉及实际账号。
- 仅一条旧测试因本轮要求改变而调整：原版要求不排除 VM；V2 明确要求排除 134/LAN，现验证该新边界。没有删掉失败测试。
- `artifacts/windivert-ui.json`：候选真实 WPF 主界面启动、规则配置读写隔离和安全停止验证通过，退出码 0，TrafficEnforcement=false。
- `artifacts/windivert-xray-config-check.log`：Xray 26.10.10 对 HTTP fixture 配置返回 Configuration OK，退出码 0。不绑定端口、不连接生产上游。
- `artifacts/windivert-native-readonly.json`：正常 EXE 执行 WinDivertHelperCalcChecksums=true，ExistingDriverReadOnlyReady=true；CaptureOpened=false、DriverInstalled=false、DriverReloaded=false。
- `artifacts/windivert-driver-signature.json`：既有 WinDivert64.sys 签名 Valid，SHA256 8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2。DLL SHA256 C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2，未签名，但本轮正常加载辅助函数成功。
- `artifacts/windivert-security.json`：SAC=1，未关闭保护；观察窗口无匹配候选/WinDivert 的 3077 事件。该结论不代表未来所有捕获操作均获许可。
- `artifacts/windivert-network-diff.json` / `windivert-process-preservation.json`：四类网络状态零差异，原有目标进程均保留同一实例。没有重新验证 GPT-6 或 DOT。
- `artifacts/windivert-build-sha256.json`：独立构建产物身份。

## 构建与回滚

构建命令：

```powershell
dotnet build MuseProxyRouterV2.sln -c Release --artifacts-path artifacts/windivert-development-20261014 --nologo
```

独立候选：`artifacts/windivert-development-20261014/bin/MuseProxyRouterV2.App/release/MuseProxyRouterV2.exe`。

源码和测试备份：`artifacts/windivert-backup-20261014-022313/src` 与 `tests`。回滚仅恢复本次 V2 源码修改/移出本次新增文件；先保留后续改动，不能直接覆盖其他工作。当前运行的 V2、原版安装、桌面快捷方式、配置及代理链路未替换，因此无需生产网络回滚。不得用候选启动/停止生产进程。

## 取证边界与后续门禁

本轮证明源码编译、离线行为、回环协议和非捕获 DLL 执行资格，不证明真实透明分流。

- 旧 TCP 连接按原版策略保留原路径，不强制迁移；真实验收应识别新连接，不能宣称已接管所有正在运行进程的既有会话。
- WinDivert NETWORK 层不提供 PID，使用 IP Helper TCP owner table 关联；未知归属不能宣称受 PROXY 保护。Strict Proxy 限于已正确识别且被捕获的 IPv4 TCP。
- UDP、QUIC、IPv6 均不属于本次迁移，未宣称支持。
- 下一轮单独批准管理员、组件执行、独立仅进程恢复任务及限定捕获窗口后，先验证真实新建测试连接、未匹配 DIRECT、实际出口、句柄关闭和停止清理。遇到 Windows 安全拦截立即停止相关执行，不安装/重载驱动，不修改安全策略。
- 当前普通 WPF 启动不会自动授予捕获能力；受保护 CaptureSafetyFactory 已接通源码，但真实任务/捕获组合必须另外验收，不能将本轮 UI 启动 PASS 视为路由 PASS。

本轮结束：NOT_DEPLOYED；未开启 TUN，未进行真实捕获或网络重定向。