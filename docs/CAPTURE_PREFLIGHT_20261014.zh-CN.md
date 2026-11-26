# MUSE_PROXY_ROUTER_V2_CAPTURE_PREFLIGHT

结论：**BLOCKED**。本轮只检查和准备，没有打开任何 WinDivert 捕获句柄，没有修改转发核心源码。

| 字段 | 结果 |
|---|---|
| DRIVER | PASS：既有 WinDivert Running，StartMode=Disabled，SYS 签名 Valid，哈希与候选门禁一致；未安装、启动或重载驱动 |
| WINDOWS_SECURITY | PARTIAL：候选 EXE、恢复程序、WinDivert DLL 校验和辅助函数正常执行；SAC=1，当前窗口未发现对应 3077；真实 WinDivertOpen 未验证，当前令牌非管理员 |
| CAPTURE_FILTER | BLOCKED：默认过滤器全局捕获出站/回环 IPv4 TCP，不能保证无关进程和控制连接不进入捕获队列 |
| WATCHDOG | PARTIAL：独立恢复 EXE 的 60 秒模拟超时通过（60075ms），但没有独立关闭真实捕获所属进程的闭环 |
| CRASH_RECOVERY | PARTIAL：263/263 回归与独立测试进程退出触发通过；真实持句柄进程崩溃、卡死后的恢复未验证 |
| NETWORK_UNCHANGED | PASS：Routes、DNS、Adapters、Proxy 前后差异为 0；基线应用进程保持同一实例 |
| REAL_CAPTURE | NOT_TESTED |
| BLOCKERS | 限定捕获入口、独立终止捕获所属进程、恢复遇到外部网络漂移时的自身清理，以及本次实际管理员资格 |
| OWNER_NEXT_ACTION | 先收口下述两个候选安全机制，再复验；目前不应授权真实捕获 |

## 当前直接证据

1. `src/MuseProxyRouterV2.Core/Capture/Router.cs:88-89`：没有 testPorts 时 sources=true，实际表达式为 `ip and tcp and not impostor and (outbound or loopback) and ((true) or tcp.SrcPort == relayPort)`。因此所有符合方向的 IPv4 TCP 都先进入捕获队列。
2. `Router.cs:134-145`：PID、规则和本地地址排除发生在捕获后的 Decide 中。DIRECT 决策不等于过滤器从未捕获该流量。若捕获线程停顿，即使本应 DIRECT 的现有通信也可能受影响。
3. `CaptureIntegration.cs:66`：WinDivertProvider 构造 Router 没有传入 testPorts，当前受保护工厂无法直接生成仅测试端口的捕获入口。
4. `Router.cs:139`：旧 testPorts 模式还跳过 LocalControl 分支；不能直接把它当成本轮要求的 localhost/134 排除机制。
5. `OwnedWindowsSession.cs:112` 起：StopOwnedProcess 仅允许 xray.exe、sing-box.exe。捕获句柄由 V2 进程持有，独立恢复程序目前不能终止该所属进程。
6. `CaptureIntegration.cs` 中 250ms MonitorAsync 仍在 V2 主进程内。它可以响应恢复证明失效，但不能作为 V2 卡死时独立止捕保障。原版 Mock 停止和 OS 子进程生命周期测试不能替代此验证。
7. `OwnedRecoveryWorker.cs:41-42`：先执行网络 Plan，后结束自有组件；ProcessOnly 模式遇到外部网络漂移会抛错，可能阻止自身进程清理。正确处理应保持不改外部网络，同时仍允许在身份验证后结束自己创建的测试进程。
8. WinDivert NETWORK 层不提供 processId，不能把内核过滤器写成 PID 白名单来宣称隔离。官方能力说明：https://reqrypt.org/windivert-doc.html#divert_layer 。本轮仅访问文档，不打开任何 FLOW/SOCKET/REFLECT 句柄。

本轮确认的是安全门禁尚有缺口，并非发现运行中的生产网络故障。

## 本轮实际验证

- driver-security.json：签名 Valid，服务 Running / Disabled，SAC=1，Administrator=false。
- native-readonly.json：Helper=true、ExistingDriverReadOnlyReady=true、CaptureOpened=false、DriverInstalled=false、DriverReloaded=false。纯辅助函数成功不等于实际打开句柄成功。
- recovery-readonly.json：恢复 EXE 启动、网络清单读取成功；Administrator=false、NetworkMutation=false。本轮没有 UAC 提升，也没有注册管理员任务。过去的管理员检查不能代替本轮候选任务身份核验。
- tests.json / tests.log：本轮重新运行 263/263，包括 Mock 捕获异常、关闭、反复启停、单连接隔离、停止清理和资源归零，以及独立 fixture 管理进程退出时子进程回收。所有捕获均为 Mock，协议测试仅回环。
- timer-launch.json / timer-receipt.json：独立恢复 EXE 在没有 V2 主程序的情况下正常运行，触发 Timeout，ElapsedMs=60075，Result=PASS；模拟清单为空，没有执行任何系统网络撤销。
- crash-process-evidence.json / crash-receipt.json：只结束本轮启动的独立 --lifetime-child fixture；恢复 EXE 继续存活并在约155ms触发 OwnedProcessExited、PASS。没有结束任何原有 ChatGPT/Codex/Chrome/V2。
- network-diff.json：四类状态零差异；process-preservation.json：基线进程 PID/启动时间保持。
- cleanup.json：候选测试及恢复进程无残留，没有创建临时计划任务。证据文件保留。

## 两个最小候选收口项

A. 专用测试捕获范围：把受保护生命周期的测试参数传到 Router；测试客户端在捕获前绑定并独占源地址/端口，记录 PID、启动时间、绝对路径和 SHA256。过滤器只包含经核验的客户端/目标五元组，以及中继回复所需的严格限定分支，不允许 true 全局分支。localhost 中仅该中继回复分支可进入，其他回环、20808、134 Gateway 必须从捕获表达式中排除。PID/五元组验证失败时禁止开始测试，不使用默认四条应用规则。

B. 独立硬停止：同一候选工程内使用独立、唯一身份的测试捕获所属进程。独立看门狗记录并验证其 PID+启动时间+完整路径+SHA256+RunId，超时/卡死时可结束这个测试所属进程，从而不依赖主程序 finally 或 250ms Monitor。不得仅按 MuseProxyRouterV2.exe 名称结束进程；不得结束当前已运行的管理界面。外部网络漂移要保存告警，不能阻止经过身份核验的自身进程清理，也不得因此恢复/覆盖外部路由或 DNS。

以上为准备方案，本轮没有修改实现，更未执行真实捕获。

## 60 秒真实测试草案（未就绪，不得执行）

前置条件：完成 A/B；离线过滤器/权限/所有权故障模拟通过；正常 DLL 及驱动资格有效；Owner 单独授权真实捕获及正规 UAC；独立看门狗已启动并验证回执，离线硬停止路径已验收。若驱动不再 Running，则停止，不尝试重载。

- 开始前：保存网络基线、原有代理 PID/启动时间与必要 TCP 连接元数据；生成独立 RunId。规则只含自有测试客户端的精确可执行路径，不含 ChatGPT、Codex、Chrome。另启动未匹配 DIRECT fixture，先记录直连基线。
- 范围绑定：由测试客户端独占源端口，预先核验目标 IPv4/端口，生成并校验限定表达式；记录实际完整过滤器与中继端口。目标选择应使用低流量、无账号的受控 HTTPS 端点；不能用 GPT-6 请求。
- t=0：独立看门狗保护窗口开始；保存唯一截止时间。只有就绪回执、实际管理员身份、组件资格和范围检查都通过，才允许后续打开句柄。
- t<=10s：打开仅测试范围的捕获。记录句柄所属 PID、测试 PID、五元组、规则、Connection ID，以及 Xray 的独立 20808 归属。Xray 控制/134 上游应在过滤器外。
- t=10–30s：一条指定测试进程代理请求、一条未匹配 fixture 请求；核验两者连接归属和出口，不把 accepted/CONNECT 200 等同完整成功。只留时间、端点、状态、字节计数，不留正文或凭据。
- t=30–45s：正常停止；记录 WinDivert shutdown/close、Worker 退出、监听释放、Xray/测试进程退出。任何超出白名单的连接进入捕获队列、身份不符、权限/安全拦截或恢复就绪失效，立即停止。
- t=55s：若所属测试进程仍存活，独立硬停止触发。该路径不依赖 V2/Codex/互联网。调度延迟和队列恢复风险仍存在，不能承诺绝对零断线或毫秒级硬截止。
- t=60s：核对进程/监听/持有句柄证据、基线网络差异与原有代理实例。无法证实清理时报告 BLOCKED，不恢复整个 Windows 网络，也不重载驱动。

首次真实测试不混入崩溃注入；正常止捕和隔离范围通过后，下一轮才考虑独立失败场景。每轮都要单独授权。

## 离线停止与风险

拟定离线停止路径：使用事先验证的本地恢复工具，读取本次已验证 manifest；严格核对测试所属进程 PID、启动时间、绝对路径、SHA256、RunId，再尝试协作停止，失败则仅结束此自有测试所属进程及其已核验自有 Xray。任何身份冲突都停止操作并记录。禁止 taskkill /IM MuseProxyRouterV2.exe、禁止停 WinDivert 服务、禁止按端口杀未知进程、禁止全局网络重置。

当前恢复工具不具备捕获所属进程的该硬停止能力，因此这不是已可用的紧急恢复命令；不能让 Owner 在真实捕获开启后依赖临时手工排障。

潜在影响：默认全局过滤器可能延迟/阻断其他应用、localhost 及代理控制连接；测试端口重用可能误归属；关闭句柄或强制退出可能丢弃在途包，现有 TCP 会话可能需要重试；主进程卡死时内部监视失效。源码规则 DIRECT 不足以消除这些风险。

本轮结论：安全准备部分已复验，真实句柄关闭及真实网络恢复 NOT_TESTED。先完成限定范围与独立止捕闭环，再申请真实捕获。