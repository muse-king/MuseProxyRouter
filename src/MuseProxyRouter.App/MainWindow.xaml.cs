using GatewayCatalog = MuseProxyRouter.Core.GatewayCatalog;
using GatewayCatalogStore = MuseProxyRouter.Core.GatewayCatalogStore;
using XrayRuntimeSettings = MuseProxyRouter.Core.XrayRuntimeSettings;
using CredentialReadException = MuseProxyRouter.Core.CredentialReadException;
using GatewayExitStatus = MuseProxyRouter.Core.GatewayExitStatus;
using GatewayExitProbe = MuseProxyRouter.Core.GatewayExitProbe;
using RoutingConfigurationException = MuseProxyRouter.Core.RoutingConfigurationException;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using System.Net.NetworkInformation;
using Microsoft.Win32;
using MuseProxyRouter.Core.Capture;
using GatewayLine = MuseProxyRouter.Core.GatewayLine;

namespace MuseProxyRouter.App;

public sealed class ApplicationRow : INotifyPropertyChanged
{
    public ProcessRule Rule { get; private set; }
    public ApplicationRow(ProcessRule rule) => Rule = Copy(rule);
    public string Label => System.IO.Path.GetFileNameWithoutExtension(Rule.Process);
    public bool IsProxy => Rule.Enabled && Rule.Action == RouteAction.PROXY;
    private string? gatewayName;
    public string? GatewayName {get=>gatewayName;set{if(gatewayName==value)return;gatewayName=value;PropertyChanged?.Invoke(this,new PropertyChangedEventArgs(nameof(LineText)));}}
    public string LineText => !IsProxy ? "DIRECT" : GatewayName ?? (Rule.Line == GatewayLine.Legacy ? "Legacy → A" : "Gateway " + Rule.Line);
    public string ActionText => IsProxy ? (Rule.FailurePolicy == ProxyFailurePolicy.STRICT_PROXY ? "STRICT" : "PROXY") : "DIRECT";
    public string PolicyDescription => IsProxy ? Rule.FailurePolicy.ToString() + "; new TCP connections only; explicit local/self/upstream and preexisting exclusions." : "DIRECT";
    public string ToggleLabel => Label + " " + (IsProxy ? "ON / PROXY" : "OFF / DIRECT");
    public string MatchKind => Rule.Path.Length > 0 ? "Exact executable" : "Process name";
    public string MatchDescription => Rule.Path.Length > 0 ? Rule.Path : "Matches " + Rule.Process + " in every installation directory.";
    public void Replace(ProcessRule rule) { Rule = Copy(rule); PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null)); }
    public static ProcessRule Copy(ProcessRule rule) => new() { Name = rule.Name, Process = rule.Process, Path = rule.Path, Enabled = rule.Enabled, Action = rule.Action, FailurePolicy = rule.FailurePolicy, Line = rule.Line, LegacyFields = rule.LegacyFields is null ? null : new(rule.LegacyFields) };
    public event PropertyChangedEventHandler? PropertyChanged;
}

public partial class MainWindow : Window
{
    private readonly ConfigStore store;
    private readonly GatewayCatalogStore gatewayStore;
    private GatewayCatalog gatewayCatalog;
    private readonly string startJournal;
    private string startStage="Idle";
    private bool checkingGateways;
    private readonly DispatcherTimer exitTimer=new(){Interval=TimeSpan.FromSeconds(60)};
    private readonly Dictionary<GatewayLine,GatewayExitStatus> exitStatuses=new(){[GatewayLine.A]=new(GatewayLine.A),[GatewayLine.B]=new(GatewayLine.B)};
    private CancellationTokenSource? exitCheck;
    private void ShowExits()=>GatewayStatusText.Text=string.Join("\n",exitStatuses.Values.Select(s=>s.Display.Replace("Gateway "+s.Line+" ·", (session?.ActiveGateways?.Lines.FirstOrDefault(l=>l.Entry.Line==s.Line)?.Entry.Name ?? gatewayCatalog.Gateways.FirstOrDefault(g=>g.Line==s.Line)?.Name ?? "Gateway "+s.Line)+" ·")));
    private void ExitsStopped()
    {
        exitCheck?.Cancel();
        foreach(var line in exitStatuses.Keys.ToArray())exitStatuses[line]=exitStatuses[line] with {Online=false,Detail="Unavailable · 本实例 Xray 未运行"};
        ShowExits();
    }
    private readonly WindowPreferencesStore preferences;
    private readonly bool previewOnly;
    private readonly ObservableCollection<ApplicationRow> rules = [];
    private readonly BoundedLogBuffer<string> logs = new(400);
    private readonly BoundedLogBuffer<ConnectionLog> pending = new(1000);
    private readonly DispatcherTimer refreshTimer = new() { Interval = TimeSpan.FromMilliseconds(200) };
    private readonly DispatcherTimer changeTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly HashSet<string> pendingChanges = [];
    private readonly CancellationTokenSource lifetime = new();
    private readonly NetworkDiagnostics networkDiagnostics;
    private readonly NetworkObservation? networkObservation;
    private NetworkDiagnosticsWindow? networkWindow;
    private DataplaneHealth probeHealth = new();
    private Router? router;
    private MuseProxyRouter.Core.DesktopRoutingSession? session;
    private RouterConfig saved;
    private string? activeHost;
    private int activePort;
    private bool closing, closeRequested, busy, pendingConfiguration;
    private DateTimeOffset? lastChecked;
    private bool? lastCheckPassed;
    public MainWindow() : this(StartupConfigPath(), false) { }
    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd != IntPtr.Zero)
        {
            int useDark = 1;
            if (DwmSetWindowAttribute(hwnd, 20, ref useDark, sizeof(int)) != 0)
                DwmSetWindowAttribute(hwnd, 19, ref useDark, sizeof(int));
        }
    }
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
    public static string StartupConfigPath()
    {
        return System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "MuseProxyRouter",
            "config.json");
    }
    // UI test host always supplies an isolated config and cannot start WinDivert.
    public MainWindow(string configPath, bool previewOnly)
    {
        startJournal=Path.Combine(Path.GetDirectoryName(Path.GetFullPath(configPath))!,"start-failures.jsonl");
        this.previewOnly = previewOnly;
        gatewayStore=new(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(configPath))!,"gateways.json"));
        var runtimePath=Path.Combine(AppContext.BaseDirectory,"xray-runtime.json");
        gatewayCatalog=File.Exists(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(configPath))!,"gateways.json"))?gatewayStore.Load():!previewOnly && File.Exists(runtimePath)?gatewayStore.LoadOrMigrate(XrayRuntimeSettings.Load(runtimePath)):new GatewayCatalog();
        store = new(configPath); saved = File.Exists(configPath) ? store.Load() : new RouterConfig { ProxyHost="127.0.0.1", ProxyPort=20828, Rules=[] };
        networkDiagnostics = new(new(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(configPath)!, "Diagnostics")));
        if (!previewOnly) networkObservation = new(networkDiagnostics, () => saved.Rules.Select(r => r.Process).Distinct(StringComparer.OrdinalIgnoreCase).ToArray());
        preferences = new(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(configPath))!, "ui-preferences.json"));
        InitializeComponent();
        DesktopWindowPlacement.Apply(this, preferences.Load());
        RefreshGatewayNames();
        HostBox.Text = saved.ProxyHost; PortBox.Text = saved.ProxyPort.ToString();
        foreach (var rule in saved.Rules) rules.Add(new(rule)); Applications.ItemsSource = rules;
        if (store.RecoveryMessage is { } message) AddLog(message);
        AddLog("Routing OFF. Existing application connections remain untouched.");
        Closing += Window_Closing;
        NetworkChange.NetworkAddressChanged += NetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged += NetworkAvailabilityChanged;
        SystemEvents.SessionSwitch += SessionChanged;
        changeTimer.Tick += (_, _) => {
            changeTimer.Stop();
            foreach (var name in pendingChanges) { router?.Health.ObserveEvent(name); AddLog($"Observed {name}; no restart requested."); }
            pendingChanges.Clear(); router?.Health.Validate(); Refresh();
        };
        refreshTimer.Tick += (_, _) => {
            var updates = pending.Drain();
            foreach (var entry in updates) logs.Add(entry.ToString());
            if (updates.Length > 0) RenderLogs();
            Refresh();
        };
        exitTimer.Tick += async (_,_) => await CheckGatewaysAsync();
        Loaded += async (_,_) => { if(!previewOnly){exitTimer.Start();await CheckGatewaysAsync();} };
        Refresh(); refreshTimer.Start();
    }
    private RouterConfig Config(IEnumerable<ProcessRule>? updated = null) => new() {
        ProxyHost = saved.ProxyHost, ProxyPort = saved.ProxyPort, FailOpen = true,
        StartMinimized = saved.StartMinimized, RunAtStartup = false,
        Rules = (updated ?? rules.Select(r => r.Rule)).Select(ApplicationRow.Copy).ToList()
    };
    private async Task PersistRulesAsync(IEnumerable<ProcessRule> updated)
    {
        var next = Config(updated); MuseProxyRouter.Core.DesktopRoutingSession.ValidateRules(next);
        if (session is not null) MuseProxyRouter.Core.DesktopRoutingSession.Validate(next);
        // Commit first; failed persistence leaves the running snapshot unchanged.
        await store.SaveAsync(next, lifetime.Token);
        saved = next;
        if (router is not null) { router.UpdateRules(next.Rules); pendingConfiguration = false; }
        else pendingConfiguration = session is not null;
    }
    public async Task SetApplicationProxyAsync(ApplicationRow row, bool proxy)
    {
        var next = ApplicationRow.Copy(row.Rule); next.Enabled = true; next.Action = proxy ? RouteAction.PROXY : RouteAction.DIRECT; if (!proxy) next.Line = GatewayLine.Legacy;
        await PersistRulesAsync(rules.Select(r => ReferenceEquals(r,row) ? next : r.Rule));
        row.Replace(next); AddLog($"{next.Process}: {next.Action}." + (router is not null ? " Applied live." : ""));
    }
    public async Task AddApplicationAsync(ProcessRule rule)
    {
        var next = ApplicationRow.Copy(rule); if (!next.Enabled) { next.Enabled = true; next.Action = RouteAction.DIRECT; }
        await PersistRulesAsync(rules.Select(r => r.Rule).Append(next)); rules.Add(new(next));
        AddLog($"Added {next.Process}: {next.Action}." + (router is not null ? " Applied live." : ""));
    }
    public async Task EditApplicationAsync(ApplicationRow row, ProcessRule rule)
    {
        var next = ApplicationRow.Copy(rule); if (!next.Enabled) { next.Enabled = true; next.Action = RouteAction.DIRECT; }
        await PersistRulesAsync(rules.Select(r => ReferenceEquals(r,row) ? next : r.Rule)); row.Replace(next);
        AddLog($"Updated {next.Process}." + (router is not null ? " Applied live." : ""));
    }
    public async Task DeleteApplicationAsync(ApplicationRow row)
    {
        await PersistRulesAsync(rules.Where(r => !ReferenceEquals(r,row)).Select(r => r.Rule)); rules.Remove(row);
        AddLog($"Removed {row.Rule.Process}." + (router is not null ? " Applied live." : ""));
    }
    public async Task SaveProxyAsync(string host, string portText)
    {
        if (!int.TryParse(portText, out var port)) throw new InvalidDataException("Port must be between 1 and 65535.");
        if (host.Trim() != "127.0.0.1" || port != 20828) throw new InvalidDataException("Managed Xray requires 127.0.0.1:20828.");
        var next = Config(); next.ProxyHost = host.Trim(); next.ProxyPort = port; MuseProxyRouter.Core.DesktopRoutingSession.ValidateRules(next);
        await store.SaveAsync(next, lifetime.Token); saved = next;
        HostBox.Text = saved.ProxyHost; PortBox.Text = saved.ProxyPort.ToString();
        // Never recreate a running Router. Changed upstream is pending until manual Stop/Start.
        lastChecked = null; lastCheckPassed = null; if (router is null) probeHealth = new();
        AddLog(router is null ? "Proxy server configuration saved." : "Proxy server saved; applies on next manual Start. Current connections unchanged.");
        ProxyEditor.Visibility = Visibility.Collapsed; ProxyNormal.Visibility = Visibility.Visible; Refresh();
    }
    private void AddLog(string message) { logs.Add($"{DateTimeOffset.Now:HH:mm:ss} {message}"); RenderLogs(); }
    private void RenderLogs()
    {
        var follow = LogBox.VerticalOffset >= LogBox.ExtentHeight - LogBox.ViewportHeight - 2;
        LogBox.Text = string.Join(Environment.NewLine, logs.Snapshot()); if (follow) LogBox.ScrollToEnd();
    }
    private void Connection(ConnectionLog entry) { if (!Dispatcher.HasShutdownStarted) pending.Add(entry); }
    public static string FriendlyUpstream(string raw) => raw switch { "ONLINE_RECENT" => "ONLINE", "UNREACHABLE" => "OFFLINE", "STALE" => "STALE", _ => "UNKNOWN" };
    public void PresentHealth(bool running, DataplaneState state, string upstream, TimeSpan? age, string diagnostics)
    {
        RoutingText.Text = running ? "ON" : "OFF"; DataplaneText.Text = state.ToString(); HealthText.Text = "● " + state;
        UpstreamText.Text = FriendlyUpstream(upstream);
        var tone = state == DataplaneState.HEALTHY ? "#7BE7D4" : state is DataplaneState.FAULTED or DataplaneState.DEGRADED ? "#EDB092" : "#94A8C4";
        HealthText.Foreground = (Brush)new BrushConverter().ConvertFromString(tone)!;
        UpstreamText.Foreground = (Brush)new BrushConverter().ConvertFromString(upstream == "ONLINE_RECENT" ? "#7BE7D4" : upstream == "UNREACHABLE" ? "#EDB092" : "#94A8C4")!;
        HealthText.ToolTip = diagnostics; DiagnosticSummary.Text = diagnostics;
        ProxyDetails.Text = lastChecked is { } check ? $"{(lastCheckPassed == true ? "Online" : "Failed")} · {RelativeAge(DateTimeOffset.Now - check)}" : age is { } freshness ? $"Last checked: {RelativeAge(freshness)}" : "Last checked: Never";
    }
    public static string RelativeAge(TimeSpan age) => age.TotalSeconds < 5 ? "just now" : age.TotalSeconds < 60 ? $"{(int)age.TotalSeconds}s ago" : age.TotalMinutes < 60 ? $"{(int)age.TotalMinutes}m ago" : $"{(int)age.TotalHours}h ago";
    private void Refresh()
    {
        foreach(var row in rules)row.GatewayName=gatewayCatalog.Gateways.FirstOrDefault(g=>g.Id==GatewayCatalog.ResolveId(row.Rule.Line))?.Name;
        var health = router?.Health ?? probeHealth;
        CoreStatusText.Text = "Xray · " + (session?.CoreState.ToString() ?? "Stopped");
        if (session?.CoreState == MuseProxyRouter.Core.CoreState.Faulted) health.Upstream(false);
        networkDiagnostics.RouterStatus((router?.State ?? DataplaneState.STOPPED).ToString(), router?.ListenerPort ?? 0, router?.ActiveSessions ?? 0, health.UpstreamStatus);
        PresentHealth(router?.Running == true, router?.State ?? DataplaneState.STOPPED, health.UpstreamStatus, health.UpstreamStatusAge, router?.Diagnostics ?? health.Diagnostics);
        ProxyAddress.Text = $"{activeHost ?? saved.ProxyHost} : {(activeHost is null ? saved.ProxyPort : activePort)}";
        var pendingProxy = activeHost is not null && (pendingConfiguration || activeHost != saved.ProxyHost || activePort != saved.ProxyPort);
        PendingProxyText.Text = "配置修改待生效：下一次手动 Start 应用；当前连接继续使用启动时的规则与线路。";
        PendingProxyText.Visibility = pendingProxy ? Visibility.Visible : Visibility.Collapsed;
        RoutingButton.Content = session is null ? "Start Routing" : router?.State == DataplaneState.FAULTED ? "清理故障资源" : "Stop Routing";
        RoutingButton.IsEnabled = !busy && !previewOnly; TestButton.IsEnabled = !busy && router?.Running == true;
        Applications.IsEnabled = !busy;
    }
    private void ObserveChange(string name)
    {
        if (Dispatcher.HasShutdownStarted) return;
        Dispatcher.BeginInvoke(() => { if (closing) return; pendingChanges.Add(name); changeTimer.Stop(); changeTimer.Start(); });
    }
    private void NetworkAddressChanged(object? sender, EventArgs e) => ObserveChange("NETWORK_ADDRESS_CHANGE");
    private void NetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => ObserveChange("NETWORK_AVAILABILITY_" + e.IsAvailable);
    private void SessionChanged(object sender, SessionSwitchEventArgs e) => ObserveChange("SESSION_" + e.Reason);
    private async Task Operation(Func<Task> operation)
    {
        if (busy) return; busy = true; Refresh();
        try { await operation(); }
        catch (RoutingConfigurationException ex) { PresentStartFailure("Configuration",ex); }
        catch (Exception ex) { AddLog($"{ex.GetType().Name}: {ex.Message}"); DiagnosticsPanel.IsExpanded = true; }
        finally { busy = false; Refresh(); }
    }
    public async Task TestConnectionAsync()
    {
        if (router?.Running != true) throw new InvalidOperationException("Start this Router before testing its owned Xray.");
        var health = router?.Health ?? probeHealth; lastChecked = DateTimeOffset.Now;
        try { var elapsed = await ConnectTunnel.TestAsync(activeHost ?? saved.ProxyHost, activeHost is null ? saved.ProxyPort : activePort, lifetime.Token); health.Upstream(true); lastCheckPassed = true; AddLog($"Test Connection: PASS · {elapsed.TotalMilliseconds:F0} ms."); }
        catch { health.Upstream(false); lastCheckPassed = false; throw; }
        finally { Refresh(); }
    }
    private async Task CheckGatewaysAsync()
    {
        if(checkingGateways || previewOnly)return;
        var owner=session;
        if(owner?.CoreState!=MuseProxyRouter.Core.CoreState.LocalReady){ExitsStopped();return;}
        checkingGateways=true;
        using var check=CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);exitCheck=check;
        async Task Probe(GatewayLine line)
        {
            (string? IPv4,string Detail) result;
            try {var endpoint=owner.ActiveGateways?.Lines.FirstOrDefault(l=>l.Entry.Line==line);result=endpoint is null?(null,"Unavailable · 未配置"):endpoint.Credential is null?(null,"Unavailable · 凭据不可用 · "+endpoint.Unavailable):await GatewayExitProbe.QueryPortAsync(endpoint.LocalPort,check.Token);}
            catch(OperationCanceledException){return;}
            catch(Exception){result=(null,"Unavailable · 检测异常");} // Isolate diagnostic failures per line.
            if(!check.IsCancellationRequested && ReferenceEquals(session,owner) && owner.CoreState==MuseProxyRouter.Core.CoreState.LocalReady){
                exitStatuses[line]=exitStatuses[line].Apply(result.IPv4,result.Detail,DateTimeOffset.UtcNow);ShowExits();
            }
        }
        try { await Task.WhenAll((owner.ActiveGateways?.Lines.Select(l=>l.Entry.Line) ?? []).Select(Probe)); }
        catch(OperationCanceledException) { }
        finally {exitCheck=null;checkingGateways=false;}
    }
    private async void GatewayCheck_Click(object sender,RoutedEventArgs e) => await CheckGatewaysAsync();
    private async void Test_Click(object sender, RoutedEventArgs e) => await Operation(TestConnectionAsync);
    private void ProxyEdit_Click(object sender, RoutedEventArgs e) { HostBox.Text = saved.ProxyHost; PortBox.Text = saved.ProxyPort.ToString(); ProxyEditor.Visibility = Visibility.Visible; ProxyNormal.Visibility = Visibility.Collapsed; HostBox.Focus(); }
    private void ProxyCancel_Click(object sender, RoutedEventArgs e) { ProxyEditor.Visibility = Visibility.Collapsed; ProxyNormal.Visibility = Visibility.Visible; }
    private void RefreshGatewayNames()
    {
        GatewayAddresses.Text=string.Join("\n",gatewayCatalog.Gateways.Select(g=>$"{g.Name} · {g.Address}:{g.Port}"));
        foreach(var row in rules){row.GatewayName=gatewayCatalog.Gateways.FirstOrDefault(g=>g.Id==GatewayCatalog.ResolveId(row.Rule.Line))?.Name;row.Replace(row.Rule);}
    }
    private void ManageGateways_Click(object sender,RoutedEventArgs e)
    {
        if(busy || previewOnly)return;
        try{new GatewayManagerWindow(gatewayStore,gatewayCatalog,rules.Select(r=>r.Rule).ToArray()){Owner=this}.ShowDialog();
            gatewayCatalog=gatewayStore.Load();pendingConfiguration=session is not null;RefreshGatewayNames();AddLog("线路修改将在下次手动 Start 生效，当前连接未改变。");}
        catch(Exception error){MessageBox.Show(this,"线路读取失败："+error.GetType().Name+"。当前运行未改变。","Gateway");}
    }
    private async void ProxySave_Click(object sender, RoutedEventArgs e) => await Operation(() => SaveProxyAsync(HostBox.Text, PortBox.Text));
    private async Task StopSessionAsync()
    {
        if(session is not null)await session.DisposeAsync();
        session=null;router=null;activeHost=null;activePort=0;ExitsStopped();
    }
    private async void Routing_Click(object sender, RoutedEventArgs e) => await Operation(async () => {
        try {
            StartupErrorText.Visibility=Visibility.Collapsed;
            startStage="Permission";
            if (previewOnly) throw new InvalidOperationException("UI-only preview cannot start routing.");
            if (session is not null) {
                startStage="StopOwnedSession"; await StopSessionAsync();return;
            }
            startStage="Administrator";
            if (!Router.IsAdministrator) throw new UnauthorizedAccessException();
            startStage="Configuration";
            var config=Config();MuseProxyRouter.Core.DesktopRoutingSession.Validate(config);
            startStage="XraySettings";
            var settings=MuseProxyRouter.Core.XrayRuntimeSettings.Load(Path.Combine(AppContext.BaseDirectory,"xray-runtime.json"));
            startStage="SaveConfiguration";await store.SaveAsync(config,lifetime.Token);
            gatewayCatalog=gatewayStore.Load();
            session=new(settings,gatewayCatalog);
            try { await session.StartAsync(config,networkDiagnostics,Connection,lifetime.Token);router=session.Router;pendingConfiguration=false;activeHost=config.ProxyHost;activePort=config.ProxyPort; exitStatuses.Clear();foreach(var line in session.ActiveGateways!.Lines)exitStatuses[line.Entry.Line]=new(line.Entry.Line);_=CheckGatewaysAsync(); }
            catch {
                startStage=session.StartStage;router=session.Router;
                await session.DisposeAsync();session=null;router=null;activeHost=null;throw;
            }
        } catch(Exception error) { PresentStartFailure(startStage,error); }
    });
    private void PresentStartFailure(string stage,Exception error)
    {
        var advice=stage switch {
            "Administrator" => "请重新打开新版，在 Windows UAC 窗口批准管理员启动；不要使用其他 Windows 账户，以免无法读取当前用户凭据。",
            "CaptureLease" => "捕获锁被其他 Router 占用或无权访问。旧版运行时新版必须拒绝接管；仅在批准的切换窗口手动停止旧版 Routing 后重试。",
            "Configuration" => "检查规则：完整 EXE 路径、STRICT，以及本地上游 127.0.0.1:20828。",
            "XraySettings" or "CredentialsBinding" => "检查独立目录的 xray-runtime.json 和当前用户的加密凭据；不要复制明文密码。",
            _ when stage.StartsWith("Xray",StringComparison.Ordinal) => "检查 20828/20818/20819 占用、Xray 哈希、当前用户凭据和 Windows 拦截记录；不要停止不明进程。",
            "WinDivertQualification" or "WinDivertCapture" => "检查已安装驱动、DLL 哈希和管理员权限。新版只会在明确 Start 后启动已校验的现有驱动，不重置或卸载驱动。",
            "StopOwnedSession" => "本实例清理未完成。保留故障状态，不要启动第二个捕获器。",
            _ => "请保留失败记录核对该阶段；未自动切换其他程序或网络。"
        };
        if(error is RoutingConfigurationException configError) advice=configError.Guidance;
        if(error is CredentialReadException credentialError)
            advice=$"Gateway {credentialError.Line} · {credentialError.Operation} · {credentialError.Failure}\n凭据文件：{credentialError.CredentialPath}\n使用原 Windows 用户及现有安全导入流程恢复；不要创建空凭据或发送密码。";
        var code=$"{error.GetType().Name} / 0x{error.HResult:X8}";
        string persistence="失败记录："+startJournal;
        try {
            Directory.CreateDirectory(Path.GetDirectoryName(startJournal)!);
            File.AppendAllText(startJournal,System.Text.Json.JsonSerializer.Serialize(new{Utc=DateTimeOffset.UtcNow,Stage=stage,Exception=error.GetType().Name,error.HResult,RuleNumber=(error as RoutingConfigurationException)?.RuleNumber,Field=(error as RoutingConfigurationException)?.Field,CredentialLine=(error as CredentialReadException)?.Line,CredentialPath=(error as CredentialReadException)?.CredentialPath,CredentialOperation=(error as CredentialReadException)?.Operation,CredentialFailure=(error as CredentialReadException)?.Failure,Stack=error is CredentialReadException ? error.InnerException?.StackTrace : null})+Environment.NewLine);
        } catch { persistence="失败记录无法写入；请保存此提示。"; }
        StartupErrorText.Text=$"Routing 操作失败 · {stage} · {code}\n{advice}\n{persistence}";
        StartupErrorText.Visibility=Visibility.Visible;
        AddLog($"Routing failed: {stage}; {code}");DiagnosticsPanel.IsExpanded=true;
        if(!previewOnly)MessageBox.Show(this,StartupErrorText.Text,"Muse Router · Routing 未启动或清理未完成",MessageBoxButton.OK,MessageBoxImage.Warning);
    }
    private async void AppToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is ToggleButton toggle && toggle.DataContext is ApplicationRow row) { var requested = toggle.IsChecked == true; await Operation(() => SetApplicationProxyAsync(row, requested)); toggle.SetCurrentValue(ToggleButton.IsCheckedProperty, row.IsProxy); }
    }
    private async void Add_Click(object sender, RoutedEventArgs e)
    {
        if (busy) return; var rule = EditRule(new()); if (rule is not null) await Operation(() => AddApplicationAsync(rule));
    }
    private async void Edit_Click(object sender, RoutedEventArgs e)
    {
        if (busy) return; if (sender is FrameworkElement { DataContext: ApplicationRow row }) { var next = EditRule(row.Rule); if (next is not null) await Operation(() => EditApplicationAsync(row,next)); }
    }
    private async void Delete_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: ApplicationRow row }) await Operation(() => DeleteApplicationAsync(row));
    }
    private ProcessRule? EditRule(ProcessRule original) { var dialog = new AppRuleDialog(original,gatewayCatalog.Gateways) { Owner = this }; return dialog.ShowDialog() == true ? dialog.Result : null; }
    public DiagnosticSnapshot NetworkSnapshot => networkDiagnostics.Snapshot();
    public string DiagnosticReport() => networkDiagnostics.ExportReport();
    private void NetworkDiagnostics_Click(object sender, RoutedEventArgs e)
    {
        if (networkWindow is not null) { networkWindow.Activate(); return; }
        networkWindow = new(networkDiagnostics, ExportDiagnosticsAsync) { Owner = this };
        networkWindow.Closed += (_, _) => networkWindow = null; networkWindow.Show();
    }
    private async Task ExportDiagnosticsAsync()
    {
        var dialog = new SaveFileDialog { Title = "导出脱敏诊断报告", Filter = "JSON report|*.json", FileName = $"Muse-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.json" };
        if (dialog.ShowDialog(this) != true) return;
        try { await File.WriteAllTextAsync(dialog.FileName, DiagnosticReport()); AddLog("脱敏诊断报告已导出。"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AddLog("诊断报告导出失败；转发不受影响。"); }
    }
    private async void ExportDiagnostics_Click(object sender, RoutedEventArgs e) => await ExportDiagnosticsAsync();
    private void CopyDiagnostics_Click(object sender, RoutedEventArgs e)
    { try { Clipboard.SetText(networkDiagnostics.Summary()); AddLog("诊断摘要已复制。"); } catch { AddLog("剪贴板当前不可用。"); } }
    public async Task VerifyIntegratedUi(string report)
    {
        if (!previewOnly || !Dispatcher.CheckAccess()) throw new InvalidOperationException("UI fixture only.");
        var a = new ProcessRule { Process="curl.exe", Path=Path.Combine(Environment.SystemDirectory,"curl.exe"), Action=RouteAction.PROXY, Line=GatewayLine.A, FailurePolicy=ProxyFailurePolicy.STRICT_PROXY };
        await AddApplicationAsync(a);
        var b=ApplicationRow.Copy(a); b.Line=GatewayLine.B;
        await EditApplicationAsync(rules[0],b);
        if (rules[0].Rule.Line != GatewayLine.B) throw new InvalidOperationException("B was not persisted.");
        var read=store.Load(); if(read.Rules[0].Line!=GatewayLine.B) throw new InvalidOperationException("Reload mismatch.");
        await SetApplicationProxyAsync(rules[0],false);
        if(rules[0].Rule.Line!=GatewayLine.Legacy || rules[0].IsProxy) throw new InvalidOperationException("DIRECT retained a proxy line.");
        await EditApplicationAsync(rules[0],a);
        var invalid=new ProcessRule {Process="chrome.exe",Path="",Enabled=false,Action=RouteAction.PROXY,Line=GatewayLine.A,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY};
        rules.Add(new(invalid));
        var beforeToggle=File.ReadAllText(Path.Combine(Path.GetDirectoryName(startJournal)!,"config.json"));
        try {await SetApplicationProxyAsync(rules.Last(),true);throw new InvalidOperationException("Invalid toggle accepted");}
        catch(RoutingConfigurationException e){if(e.Field!="ProcessPath")throw;}
        if(rules.Last().Rule.Enabled || File.ReadAllText(Path.Combine(Path.GetDirectoryName(startJournal)!,"config.json"))!=beforeToggle)throw new InvalidOperationException("Rejected toggle changed state");
        // Stop must not consult malformed saved or visible rules.
        rules.Last().Rule.Enabled=true;await StopSessionAsync();rules.RemoveAt(rules.Count-1);
        var dialog=new AppRuleDialog(a); if(dialog.LineBox.SelectedIndex!=1) throw new InvalidOperationException("Dialog line mismatch.");
        dialog.Close();
        PresentStartFailure("CaptureLease",new InvalidOperationException("fixture secret must not be logged"));
        if(StartupErrorText.Visibility!=Visibility.Visible || !StartupErrorText.Text.Contains("CaptureLease"))throw new InvalidOperationException("Failure not visible");
        PresentStartFailure("Administrator",new UnauthorizedAccessException("fixture secret must not be logged"));
        var journal=File.ReadAllText(startJournal);
        if(!journal.Contains("CaptureLease") || !journal.Contains("Administrator") || journal.Contains("fixture secret"))throw new InvalidOperationException("Failure journal incorrect");
        exitStatuses[GatewayLine.A]=new GatewayExitStatus(GatewayLine.A).Apply("38.126.114.137","Online",DateTimeOffset.UtcNow);
        exitStatuses[GatewayLine.B]=new GatewayExitStatus(GatewayLine.B).Apply("23.165.184.155","Online",DateTimeOffset.UtcNow.AddMinutes(-2)).Apply(null,"Offline/Unavailable · 超时",DateTimeOffset.UtcNow);
        ShowExits();
        if(!GatewayStatusText.Text.Contains("历史值")||!GatewayStatusText.Text.Contains("38.126.114.137")||exitTimer.Interval!=TimeSpan.FromSeconds(60))throw new InvalidOperationException("Exit rendering");
        StartupErrorText.Visibility=Visibility.Collapsed;DiagnosticsPanel.IsExpanded=false;
        await Dispatcher.InvokeAsync(()=>{},DispatcherPriority.Background);
        UpdateLayout();
        var bitmap=new System.Windows.Media.Imaging.RenderTargetBitmap((int)ActualWidth,(int)ActualHeight,96,96,PixelFormats.Pbgra32);
        bitmap.Render(this);var encoder=new System.Windows.Media.Imaging.PngBitmapEncoder();encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bitmap));
        using(var file=File.Create(report+".png"))encoder.Save(file);
        await File.WriteAllTextAsync(report,System.Text.Json.JsonSerializer.Serialize(new{Status="PASS",InvalidToggleRejected=true,RejectedSaveUnchanged=true,StopIgnoresInvalidRules=true,ExitDisplay=true,HistoryLabel=true,RefreshIntervalSeconds=60,StartFailureVisible=true,StageJournal=true,SecretMessageExcluded=true,DarkUi=true,LineA=true,LineB=true,Persistence=true,DirectResetsLine=true,Dialog=true,Capture=false,XrayStarted=false,OldConfigurationTouched=false}));
    }
    private async void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (closing) return; e.Cancel = true;
        if (closeRequested || busy) return; closeRequested = true; await Task.Yield();
        await Operation(async () => {
            if (session is not null) { await session.DisposeAsync(); session = null; router = null; }
            networkWindow?.Close();
            if (networkObservation is not null) await networkObservation.DisposeAsync();
            await networkDiagnostics.DisposeAsync();
            NetworkChange.NetworkAddressChanged -= NetworkAddressChanged; NetworkChange.NetworkAvailabilityChanged -= NetworkAvailabilityChanged; SystemEvents.SessionSwitch -= SessionChanged;
            exitTimer.Stop();exitCheck?.Cancel();changeTimer.Stop(); refreshTimer.Stop(); await lifetime.CancelAsync(); lifetime.Dispose(); try { var bounds = WindowState == WindowState.Normal ? new Rect(Left, Top, ActualWidth, ActualHeight) : RestoreBounds; preferences.Save(new(bounds.Width, bounds.Height, bounds.Left, bounds.Top)); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AddLog("Window preference could not be saved: " + ex.Message); }
            closing = true; Close();
        });
        if (!closing) closeRequested = false;
    }
}
