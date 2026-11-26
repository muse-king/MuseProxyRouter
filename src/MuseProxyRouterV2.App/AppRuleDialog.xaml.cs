using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MuseProxyRouterV2.Core.Capture;
using DesktopRoutingSession = MuseProxyRouterV2.Core.DesktopRoutingSession;
using GatewayLine = MuseProxyRouterV2.Core.GatewayLine;

namespace MuseProxyRouterV2.App;

public partial class AppRuleDialog : Window
{
    private readonly ProcessRule original;
    private sealed record Choice(string Name,GatewayLine Line,bool Direct=false);
    private void Line_Changed(object sender,SelectionChangedEventArgs e){if(LineBox.SelectedItem is Choice c)ProxyToggle.IsChecked=!c.Direct;}
    public ProcessRule? Result { get; private set; }
    public AppRuleDialog(ProcessRule rule,IReadOnlyList<MuseProxyRouterV2.Core.GatewayEntry>? gateways=null)
    {
        InitializeComponent(); DesktopWindowPlacement.ConstrainDialog(this);
        SourceInitialized += (_, _) => DesktopWindowPlacement.ConstrainDialog(this); original = rule;
        ProcessBox.Text = rule.Process; PathBox.Text = rule.Path;
        MatchBox.SelectedIndex = rule.Path.Length > 0 ? 1 : 0;
        ProxyToggle.IsChecked = rule.Enabled && rule.Action == RouteAction.PROXY;
        FailurePolicyBox.SelectedIndex = (int)rule.FailurePolicy;
        var choices=new List<Choice>{new("DIRECT",GatewayLine.Legacy,true)};
        choices.AddRange((gateways??[]).Select(g=>new Choice(g.Name,g.Line)));
        if(rule.Action==RouteAction.PROXY && !choices.Any(c=>!c.Direct && (int)c.Line==MuseProxyRouterV2.Core.GatewayCatalog.ResolveId(rule.Line)))
            choices.Add(new("Unavailable · 请先添加或重新选择线路",rule.Line));
        LineBox.ItemsSource=choices;LineBox.SelectedItem=rule.Action==RouteAction.DIRECT?choices[0]:choices.First(c=>!c.Direct && (c.Line==rule.Line || rule.Line==GatewayLine.Legacy && c.Line==GatewayLine.A));
        ProxyToggle.IsChecked = rule.Enabled && rule.Action == RouteAction.PROXY;
        if (string.IsNullOrEmpty(rule.Process)) { MatchBox.SelectedIndex=1; FailurePolicyBox.SelectedIndex=1; LineBox.SelectedIndex=choices.Count>1?1:0; }
        RunningApps.ItemsSource = ApplicationDiscovery.Discover();
    }
    private void Running_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (RunningApps.SelectedItem is DiscoveredApplication app) { ProcessBox.Text = app.Name; PathBox.Text = app.Path; }
    }
    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFileDialog { Filter = "Windows applications (*.exe)|*.exe", CheckFileExists = true, Multiselect = false };
        if (picker.ShowDialog(this) == true) { PathBox.Text = picker.FileName; ProcessBox.Text = Path.GetFileName(picker.FileName); }
    }
    private void Save_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (MatchBox.SelectedIndex == 1 && string.IsNullOrWhiteSpace(PathBox.Text)) throw new InvalidDataException("Full Path requires an absolute EXE path.");
            var rule = new ProcessRule { Name = original.Name, LegacyFields = original.LegacyFields, Process = ProcessBox.Text.Trim(), Path = MatchBox.SelectedIndex == 1 ? PathBox.Text.Trim() : "", Enabled = true, Action = ProxyToggle.IsChecked == true ? RouteAction.PROXY : RouteAction.DIRECT, FailurePolicy = (ProxyFailurePolicy)FailurePolicyBox.SelectedIndex };
            var choice=LineBox.SelectedItem as Choice ?? throw new InvalidDataException("请选择线路或 DIRECT。");
            if(choice.Direct)rule.Action=RouteAction.DIRECT;
            rule.Line = rule.Action == RouteAction.PROXY ? choice.Line : GatewayLine.Legacy;
            if (rule.Line != GatewayLine.Legacy) rule.FailurePolicy = ProxyFailurePolicy.STRICT_PROXY;
            if (rule.Path.Length > 0 && !ApplicationDiscovery.ValidExecutable(rule.Path, rule.Process)) throw new InvalidDataException("Select an existing matching EXE path.");
            new RouterConfig { Rules = [rule] }.Validate(); DesktopRoutingSession.ValidateRule(rule); Result = rule; DialogResult = true;
        }
        catch (Exception ex) { ErrorText.Text = ex.Message; }
    }
}
