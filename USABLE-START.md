# Muse Router 2.2.2 — Start Routing fix

本版保留深色 UI 和 Legacy/A/B 选线，只修启动所需流程。

## 使用

1. 保持宿主机 Veee 运行。新版打开时不自动 Routing。
2. Owner 在旧版点击 Stop Routing，再打开桌面「Muse Router【新版·双线路】」，在 Windows UAC 窗口批准管理员启动。必须使用保存 DPAPI 凭据的同一 Windows 用户，不能换另一个 Administrator 账户。
3. 先保留 curl.exe 的完整路径和 STRICT 规则，选择 Gateway A 或 B，再点击 Start Routing。每个程序通过 Edit 选择线路。
4. 界面分别显示 Xray、本地 Routing 和 Gateway A/B 的 TCP 状态。TCP 可达不等于认证/HTTPS 已验收；远端不通不会伪装成本地核心启动异常。离线线路的目标 IPv4 TCP 按 STRICT 拒绝，不自动改走另一条线路或 DIRECT。
5. 暂不切换 ChatGPT、Codex、DOT。Owner 先完成专用测试程序的实际接管验收。

## 本版启动修复

- EXE 内嵌 requireAdministrator 清单，与旧版相同，由 Windows UAC 正常请求权限；不改变 Windows 安全策略。
- Start 失败显示弹窗、界面常驻提示及 Configuration/start-failures.jsonl，记录阶段、异常类型和 HRESULT，不记录凭据或原始异常消息。
- 启动顺序：配置与权限 -> 全局捕获锁 -> 已校验的现有 WinDivert 驱动 -> 本版 Xray -> 捕获。不能取得锁就停止本次启动，不终止旧版。
- 如果已安装、哈希匹配的 WinDivert 服务停止，仅在 Owner 点击 Start 后通过 SCM 启动该服务。不安装、替换、停止或重置驱动；身份不匹配或 Windows 拦截则拒绝。
- Xray 独立管理20828/20818/20819，不接管、修改或停止旧版20808上的Xray。
- 开始/停止的失败提示区分管理员权限、配置、捕获锁、驱动、Xray 端口/凭据/配置校验/进程/监听等阶段。

## 限制与验证

Release 构建0警告/0错误，315/315回归PASS。当前代码的受管Xray实际启动、重复启动保护、停止、再启动、端口清理PASS。PE资源已核验 requireAdministrator；不是只检查源XML。

既有真实WPF Dispatcher错误展示/日志脱敏测试在补清单前通过。最终带UAC清单的界面与真实WinDivert捕获，需要Owner手动切换后验收；本轮没有停止旧版，没有打开新捕获，不把模拟生命周期测试冒充真实接管PASS。SAC保持开启；EXE未签名，若Windows拦截请停止，不绕过。

本次检查Gateway A TCP15335可达；Gateway B TCP15335超时。未修改或恢复任何Gateway。B当前不可用不能通过Router本地修复解决。

仅捕获新建、可识别、选定EXE的IPv4 TCP。IPv6、UDP/QUIC、DNS、已有连接及本地控制流量不在本版接管范围。

## 回退

新版 Stop Routing -> 确认其自有Xray与捕获已关闭 -> 打开保留的「Muse Router【旧版·当前使用】」并手动Start。宿主机Veee保持运行。不要同时运行两个捕获器；若提示清理失败，不绕过锁或终止不明进程。

配置保存在本发布目录的Configuration，独立于旧版和之前候选；不自动合并或修改旧版规则。认证仍引用宿主机当前用户受限目录中的DPAPI文件，发布目录不含密码。仅本地Git提交，无Push。
