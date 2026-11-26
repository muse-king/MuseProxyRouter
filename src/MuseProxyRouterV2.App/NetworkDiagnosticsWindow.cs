using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using MuseProxyRouterV2.Core.Capture;
using GatewayLine = MuseProxyRouterV2.Core.GatewayLine;

namespace MuseProxyRouterV2.App;

public sealed class NetworkDiagnosticsWindow : Window
{
    private readonly TextBlock status = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
    private readonly TextBox connections = new() { IsReadOnly = true, AcceptsReturn = true, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, FontFamily = new FontFamily("Consolas"), FontSize = 11 };
    private readonly TextBox failures = new() { IsReadOnly = true, AcceptsReturn = true, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, FontFamily = new FontFamily("Consolas"), FontSize = 11 };
    public NetworkDiagnosticsWindow(NetworkDiagnostics diagnostics, Func<Task> export)
    {
        Title = "网络诊断 · Muse Proxy Router"; Width = 1060; Height = 660; MinWidth = 760; MinHeight = 480;
        Background = new SolidColorBrush(Color.FromRgb(8, 19, 33)); Foreground = Brushes.White; WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("/MuseProxyRouterV2;component/Theme.xaml", UriKind.Relative) });
        var grid = new Grid { Margin = new Thickness(22) };
        foreach (var height in new[] { GridLength.Auto, GridLength.Auto, new GridLength(2, GridUnitType.Star), GridLength.Auto, new GridLength(1, GridUnitType.Star), GridLength.Auto }) grid.RowDefinitions.Add(new() { Height = height });
        void Place(UIElement control, int row) { Grid.SetRow(control, row); grid.Children.Add(control); }
        Place(status, 0); Place(new TextBlock { Text = "最近连接（连接元数据；TCP 中继字节为实测，其他字节 UNKNOWN）", Margin = new Thickness(0, 6, 0, 6) }, 1);
        Place(connections, 2); Place(new TextBlock { Text = "最近失败 / DIRECT 回退", Margin = new Thickness(0, 12, 0, 6) }, 3); Place(failures, 4);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 12, 0, 0) };
        var exportButton = new Button { Content = "导出诊断报告", Margin = new Thickness(0, 0, 10, 0) };
        exportButton.Click += async (_, _) => { exportButton.IsEnabled = false; try { await export(); } finally { exportButton.IsEnabled = true; } };
        var copy = new Button { Content = "复制诊断摘要" }; copy.Click += (_, _) => { try { Clipboard.SetText(diagnostics.Summary()); } catch { status.Text += "\n剪贴板当前不可用。"; } };
        buttons.Children.Add(exportButton); buttons.Children.Add(copy); Place(buttons, 5); Content = grid;
        string Format(DiagnosticEvent e) => $"{e.Timestamp.LocalDateTime:HH:mm:ss} [{e.ConnectionId}] {e.Process} PID={e.Pid} {e.LocalIp}:{e.LocalPort} -> {e.TargetIp}:{e.TargetPort} {e.Protocol} {e.Event} {e.Path} {e.Outcome} {e.Error} TX={e.SentBytes?.ToString() ?? "UNKNOWN"} RX={e.ReceivedBytes?.ToString() ?? "UNKNOWN"} ms={e.DurationMs?.ToString("F0") ?? "UNKNOWN"} Worker={e.Worker} Stage={e.Stage} Run={e.RunId} Cancel={e.CancellationReason}";
        void Refresh() { var s = diagnostics.Snapshot(); status.Text = diagnostics.Summary() + "\n诊断日志：" + s.LogDirectory + "\nUDP 远端地址、QUIC、TLS/HTTP 内容、认证域名及公网出口：UNKNOWN。观察记录不代表 DIRECT 泄漏。";
            connections.Text = string.Join(Environment.NewLine, s.Recent.TakeLast(100).Reverse().Select(Format)); failures.Text = string.Join(Environment.NewLine, s.Failures.TakeLast(30).Reverse().Select(Format)); }
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) }; timer.Tick += (_, _) => Refresh();
        Loaded += (_, _) => { Refresh(); timer.Start(); }; Closed += (_, _) => timer.Stop();
    }
}
