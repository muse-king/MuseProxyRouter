# MUSE_PROXY_ROUTER_V2_CAPTURE_SAFETY_FIX

2026-10-14。限定于现有 V2 候选源码和不打开 WinDivert 句柄的验证。未创建项目、VM、容器；未部署。

| 字段 | 结果 |
|---|---|
| BUILD | PASS：Release，0 警告 / 0 错误 |
| TESTS | PASS：回归 278/278；DLL 原生过滤编译/合成包求值 73/73；Windows 独立进程与端口验证 5/5 |
| FILTER_SCOPE | PASS：固定 IPv4 TCP 五元组加严格中继回复分支；真实内核捕获效果 NOT_TESTED |
| PROCESS_ISOLATION | PASS：现有 WPF EXE 的专属无界面捕获子进程模式；没有新项目 |
| INDEPENDENT_STOP | PASS：独立恢复 EXE 原生停止 Mock 捕获所属进程、重复停止和身份拒绝测试 |
| WATCHDOG | PASS：任务计划程序独立启动，管理线程不合作及捕获子进程挂起时按截止时间停止 |
| WINDOWS_SECURITY | PARTIAL：候选 EXE、恢复任务及 DLL 纯辅助函数合法执行；当前管理员令牌未取得，真实打开句柄及高权限任务仍需验收 |
| NETWORK_UNCHANGED | PASS：路由/DNS/网卡/系统代理四类快照零差异；没有操作生产应用、代理或网络配置 |
| REAL_CAPTURE | NOT_TESTED |
| BLOCKERS | 当前新候选的管理员运行/高权限恢复任务尚未验证；真实 WinDivertOpen、包重定向、句柄/队列释放未授权验证 |
| OWNER_NEXT_ACTION | 单独授权当前候选恢复程序的管理员只读资格复验，再决定限定真实捕获测试 |

## 修复一：限定五元组，不以 DIRECT 判断代替内核范围

新增 `Core/Capture/ExactTestScope.cs`。唯一允许范围是 local-IP/local-port → remote-IP/remote-port/TCP，以及 local-IP/relay-port → remote-IP/local-port/TCP 的中继回复。

生成结构：

```text
ip and tcp and not fragment and not impostor and outbound and not loopback and
ip.SrcAddr == LOCAL_IP and ip.DstAddr == TARGET_IP and
((tcp.SrcPort == CLIENT_PORT and tcp.DstPort == TARGET_PORT) or
 (tcp.SrcPort == RELAY_PORT and tcp.DstPort == CLIENT_PORT))
```

- 不再通过 true、任意 tcp.SrcPort 或全局 outbound 分支扩大测试范围。
- 拒绝回环、本机代理 10808/20808、134 Gateway、LAN 目标、IPv6、无效端口及客户端/中继冲突；片段与 impostor 排除。
- 真实 Router 必须同时得到 ExactTestScope 和测试客户端身份，否则在任何监听或捕获资源创建前拒绝。
- 真实打开前用官方 DLL 的 WinDivertHelperCompileFilter 校验；本轮只使用该纯辅助函数和 WinDivertHelperEvalFilter，不调用 Open/Recv/Send/REFLECT。
- 真实模式只接受专用 Tests EXE 作为客户端；不允许 ChatGPT/Codex/Chrome。
- 测试客户端以 ExclusiveAddressUse 绑定源端口并生成进程/范围证明。捕获端核验 PID、启动时间、路径、哈希、父进程、专用 CLI 角色及独占绑定证明；无法确认归属时终止测试，不 fail-open 冒充已代理。
- 两个原始 tuple 分支都限制同一 IP 对；其他应用、127.0.0.1:20808 和 134 上游不在表达式范围。

这是**测试连接范围**，不是按 PID 的内核进程分流。WinDivert NETWORK 层没有 PID；正式按进程分流仍需独立设计，未在本轮宣称完成。

官方纯函数/过滤语义：https://reqrypt.org/windivert-doc.html 。地址结构参考：https://raw.githubusercontent.com/basil00/WinDivert/v2.2.2/include/windivert.h 。没有下载/替换组件。

## 修复二：独立子进程及独立停止

新增 `Core/CaptureProcessIsolation.cs`，复用现有 App 和 Recovery EXE：

- App `--capture-test-host <plan>`：独立无主界面实例，只读取本次计划，不读写原 Profile，不自动启动真实捕获。
- Recovery `--watch-capture-test <plan>`：独立看门狗。由唯一临时 Task Scheduler 任务启动，避免继承 V2 UI 的 KILL_ON_JOB_CLOSE 作业。
- Recovery `--stop-capture-test <plan>`：本地离线停止入口，不依赖 V2、Codex、互联网。不使用进程名通配终止。
- Tests `--capture-client-bind <plan>`：专用独占源端口 fixture；MOCK 模式只绑定，不连接目标。NATIVE 模式还必须有 Owner 授权和真实捕获就绪证明，才允许指定目标 TCP 连接。

计划固定 RunId、截止时间、Manager/Host/Recovery 身份和五元组。`session.lock` 用 CreateNew 防止重复/并发启动覆盖活跃 RunId。进程记录包含 PID、启动时间、绝对 EXE 路径、SHA256、父 PID、CAPTURE_TEST_HOST 角色和计划哈希。

看门狗在 Ready 前核验并持有准确的 OS 进程句柄。超时/Manager 退出的快速路径直接使用该句柄终止**仅该捕获子进程**，不等待新的 PowerShell/CIM 查找，不存在按名称误杀或 PID 重用后误杀。正常停止采用协作请求加有界强停；重复停止重新核验本次身份。

截止时间最多60秒；独立守护采用单调时钟，最长55秒启动强停，保留退出核验预算。实际调度、内核清理仍可能有延迟，不宣称绝对零断线风险。

Native 句柄记录与持有进程 PID/启动时间/RunId 绑定，含进程局部句柄标记和监听端口。停止核对所属进程消失及中继监听释放；真实强退路径的证据类型是 OWNER_PROCESS_EXITED_OS_HANDLE_RELEASE，而不是伪称观察到了 WinDivertClose 返回。**本轮只验证 MOCK，真实句柄和在途包清理仍 NOT_TESTED。**

原有 ProcessOnly 恢复避免先因外部网络漂移而阻止自身组件清理：先处理已核验自有进程，再报告网络差异。不会撤销外部路由、DNS、TUN。

## 已修复的复测缺陷

- Scope 的派生 FlowKey 原先被 JSON 序列化，访问 IPv4 的 ScopeId 导致 SocketException；现仅序列化地址字符串/端口。
- Task Scheduler 的任务不存在异常可能投影为 FileNotFoundException；现按精确错误处理，不覆盖现有任务。
- 启动阶段身份就绪与独立任务就绪分别计时，均受统一截止时间约束。
- 协作停止与进程元数据查询竞争，进程已退出时原先可能出现 FormatException；现核验该所属进程确已消失后检查资源，不误报、不杀复用 PID。
- 回归复现 FAULTED 已可见但取消未完成时，Router.StartAsync 的 Running 快速返回错误宣称成功；最小 faultGate/Health 检查拒绝旧故障代际，并增加确定性测试。未扩展其他 P0 功能。

## 本轮交付证据

证据目录通过 `artifacts/capture-safety-fix-current.txt` 定位：

- regression-delivery.json / .log：278/278。
- filter-delivery.json：73/73，REAL_DLL_COMPILE_EVAL_SYNTHETIC_PACKETS，CaptureOpened=false。
- process-delivery/results.json：5/5：正常/重复停止及重复启动拒绝；管理线程不合作+捕获子进程挂起的超时停止；Worker 模拟退出；错误 RunId 拒绝停止；真实 Windows Socket 独占绑定、冲突拒绝及释放。
- 所有捕获进程测试 Mode=MOCK；不将 MOCK_HANDLE 计为真实 WinDivert 句柄。
- security.json / ci-events.json：既有 SYS 签名有效，Running / Disabled，SAC=1；无匹配候选/WinDivert 的3077事件。当前 Administrator=false。
- network-diff.json：四类状态零差异。
- process-preservation.json：原 V2、ChatGPT、Codex 等基线实例保留；Chrome PID21380观察期退出，原因未调查，不将其判为测试造成，也不宣称全部 Chrome 子进程保持不变。本轮没有操作 Chrome。
- cleanup.json：候选测试进程与临时捕获恢复任务均无残留；保留证据文件。
- source-changes.json：实际修改清单和源文件 SHA256。
- build-sha256.json：独立候选产物哈希。
- 初次失败证据保留在 isolation / isolation-r2 ...，没有删除失败项或跳过测试。

构建：

```powershell
dotnet build MuseProxyRouterV2.sln -c Release --artifacts-path artifacts/capture-safety-development-20261014 --nologo
```

## 回滚和下一步

源代码/测试备份在本轮证据目录的 backup-src、backup-tests。仅恢复本次 V2 修改，先保存后续改动；不得覆盖原 Router、生产安装和配置。本轮没有部署，因此不需要生产网络切换回滚。

离线停止工具入口已实现，但真实模式必须在下一轮管理员资格与捕获授权后使用，不能在本轮打开句柄。离线停止失败返回 BLOCKED，并保留实际资源状态；身份冲突不会用全局网络重置或名称通配补救。

候选两项安全修复和授权范围内验证完成。下一步仅建议当前候选管理员只读资格复验；真实捕获、真实进程代理及业务功能仍未验收。普通 WPF 分流入口保持未授权，未部署候选或切换当前网络。