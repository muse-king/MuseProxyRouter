using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using MuseProxyRouterV2.Core;

namespace MuseProxyRouterV2.App;
public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try
        {
            if(e.Args.Length==3&&e.Args[0]=="--verify-credentials")
            {
                ShutdownMode=ShutdownMode.OnExplicitShutdown;
                var rows=new List<object>();
                var settings=XrayRuntimeSettings.Load(Path.GetFullPath(e.Args[1]));
                foreach(var item in new[]{(GatewayLine.A,settings.SecretsPath),(GatewayLine.B,settings.GatewayBSecretsPath!)}) {
                    try {var secret=GatewaySecrets.Load(item.Item2,item.Item1);rows.Add(new{Line=item.Item1.ToString(),Pass=true,Stage="Loaded"});}
                    catch(Exception error){rows.Add(new{Line=item.Item1.ToString(),Pass=false,Error=error.GetType().Name,Code=error.HResult,Stack=error.StackTrace});}
                }
                File.WriteAllText(Path.GetFullPath(e.Args[2]),JsonSerializer.Serialize(rows));Shutdown(0);return;
            }
            if(e.Args.Length==2&&e.Args[0]=="--capture-test-host")
            {ShutdownMode=ShutdownMode.OnExplicitShutdown;Shutdown(await CaptureTestHost.Run(Path.GetFullPath(e.Args[1])));return;}
            if(e.Args.Length==2&&e.Args[0]=="--phase1b-stop")
            {ShutdownMode=ShutdownMode.OnExplicitShutdown;Phase1BEntry.RequestStop(e.Args[1]);Shutdown(0);return;}
            if(e.Args.Length>=3&&e.Args[0] is "--phase1b-precheck" or "--phase1b-live")
            {
                ShutdownMode=ShutdownMode.OnExplicitShutdown;
                bool live=e.Args[0]=="--phase1b-live";
                if(e.Args.Skip(3).Any(a=>a is not ("--authorize-network" or "--authorize-driver-initialization"))||!live&&e.Args.Length!=3)
                    throw new ArgumentException("Phase1B参数无效。");
                string report=Path.GetFullPath(e.Args[2]);Directory.CreateDirectory(Path.GetDirectoryName(report)!);
                try
                {
                    var plan=Phase1BPlan.Load(e.Args[1]);
                    string probe=report+".precheck-"+Guid.NewGuid().ToString("N");
                    var q=await Phase1BNativeProbe.Read(plan,probe);
                    bool network=live&&e.Args.Contains("--authorize-network"),driver=live&&e.Args.Contains("--authorize-driver-initialization");
                    if(!live)
                    {File.WriteAllText(report,JsonSerializer.Serialize(new{Mode="READ_ONLY_PREFLIGHT",Qualification=q,Blockers=Phase1BEntry.Blockers(q,false,false),LiveEntryConnected=true,NetworkMutation=false},new JsonSerializerOptions{WriteIndented=true}));Shutdown(0);return;}
                    var result=await Phase1BEntry.Execute(plan,q,network,driver,directory=>new NativePhase1BLifecycle(plan,directory));
                    File.WriteAllText(report,JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true}));Shutdown(result.Status=="PASS"?0:1);return;
                }
                catch(Exception error)
                {File.WriteAllText(report,JsonSerializer.Serialize(new{Status="BLOCKED",Error=error.GetType().Name,Code=error.HResult}));Shutdown(1);return;}
            }
            bool verify=e.Args.Length==2&&e.Args[0]=="--verify-ui";
            if(e.Args.Length!=0&&!verify)throw new ArgumentException("不支持的参数。");
            var configPath = verify ? Path.Combine(AppContext.BaseDirectory,"UiFixture",Guid.NewGuid().ToString("N"),"config.json") : MuseProxyRouterV2.App.MainWindow.StartupConfigPath();
            var window=new MainWindow(configPath,verify);MainWindow=window;window.Show();
            if(verify){var t=new DispatcherTimer{Interval=TimeSpan.FromSeconds(2)};t.Tick+=async (_,_)=>{t.Stop();try{await window.VerifyIntegratedUi(e.Args[1]);Shutdown(0);}catch(Exception ex){File.WriteAllText(e.Args[1],JsonSerializer.Serialize(new{Status="FAIL",Error=ex.GetType().Name}));Shutdown(1);}};t.Start();}

        }
        catch(Exception x){MessageBox.Show($"启动失败：{x.GetType().Name} / 0x{x.HResult:X8}；没有覆盖配置。","Muse Proxy Router V2");Shutdown(1);}
    }
}
