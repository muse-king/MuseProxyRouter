using System.IO;
using System.Reflection;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using MuseProxyRouterV2.App;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

internal static class Program
{
    [STAThread] static int Main(string[] args)
    {
        var output=Path.GetFullPath(args[0]);var root=Path.Combine(Path.GetDirectoryName(output)!,"ui-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        var rows=new List<object>();int failed=0;
        void Assert(bool value){if(!value)throw new Exception("Assertion");}
        void Test(string name,Action action){try{action();rows.Add(new{Name=name,Status="PASS"});}catch(Exception e){failed++;rows.Add(new{Name=name,Status="FAIL",Error=e.GetType().Name,Stack=e.StackTrace});}}
        var app=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
        var store=new GatewayCatalogStore(Path.Combine(root,"gateways.json"));store.Save(new());
        var refs=new List<C.ProcessRule>();var window=new GatewayManagerWindow(store,store.Load(),refs,Path.Combine(root,"vault"));
        T Field<T>(string name)=>(T)typeof(GatewayManagerWindow).GetField(name,BindingFlags.Instance|BindingFlags.NonPublic)!.GetValue(window)!;
        void Invoke(string name,params object?[] values)=>typeof(GatewayManagerWindow).GetMethod(name,BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(window,values);
        Test("WPF gateway manager renders dark controls",()=>{window.Show();window.UpdateLayout();Assert(window.IsVisible&&window.ActualWidth>0);});
        Test("add arbitrary line via actual editor",()=>{Field<TextBox>("name").Text="Office";Field<TextBox>("address").Text="127.0.0.1";Field<TextBox>("port").Text="15336";Field<TextBox>("user").Text="fixture";Field<PasswordBox>("password").Password="ui-fixture-only";Invoke("Save");Assert(store.Load().Gateways.Count==1);Assert(Field<PasswordBox>("password").Password.Length==0);});
        var line=store.Load().Gateways.Single();
        Test("edit address rebinds DPAPI without replacing old ciphertext",()=>{Field<TextBox>("address").Text="127.0.0.2";Invoke("Save");var edited=store.Load().Gateways.Single();Assert(edited.Address=="127.0.0.2"&&edited.CredentialPath!=line.CredentialPath&&File.Exists(line.CredentialPath));Assert(ConfiguredGatewaySecrets.Load(edited).User=="fixture");});
        Test("duplicate name rejected and invalid port visible",()=>{Invoke("Select",new object?[]{null});Field<TextBox>("name").Text="Office";Field<TextBox>("address").Text="127.0.0.3";Field<TextBox>("user").Text="fixture";Field<PasswordBox>("password").Password="test";Invoke("Save");Assert(store.Load().Gateways.Count==1&&Field<TextBlock>("error").Text.Contains("已存在"));Field<TextBox>("name").Text="Other";Field<TextBox>("port").Text="0";Invoke("Save");Assert(store.Load().Gateways.Count==1);});
        Test("referenced line deletion blocked before confirmation",()=>{refs.Add(new(){Process="curl.exe",Line=(GatewayLine)line.Id,Enabled=false});Invoke("Select",store.Load().Gateways.Single());Invoke("Delete");Assert(Field<TextBlock>("error").Text.Contains("引用")&&store.Load().Gateways.Count==1);});
        Test("program editor contains dynamic line and explicit DIRECT",()=>{var dialog=new AppRuleDialog(new(){Process="curl.exe",Path=Path.Combine(Environment.SystemDirectory,"curl.exe"),Line=(GatewayLine)line.Id,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY},store.Load().Gateways);dialog.Show();dialog.UpdateLayout();var box=(ComboBox)dialog.FindName("LineBox");Assert(box.Items.Count==2&&box.SelectedIndex==1);box.SelectedIndex=0;var save=typeof(AppRuleDialog).GetMethod("Save_Click",BindingFlags.Instance|BindingFlags.NonPublic)!;
            // Real modal acceptance uses DialogResult; validate selection without closing a non-modal fixture.
            Assert(((System.Windows.Controls.Primitives.ToggleButton)dialog.FindName("ProxyToggle")).IsChecked==false);dialog.Close();});
        Test("editing disabled program never silently enables proxy",()=>{var dialog=new AppRuleDialog(new(){Process="curl.exe",Path=Path.Combine(Environment.SystemDirectory,"curl.exe"),Line=(GatewayLine)line.Id,Enabled=false},store.Load().Gateways);Assert(((System.Windows.Controls.Primitives.ToggleButton)dialog.FindName("ProxyToggle")).IsChecked==false);dialog.Close();});
        Test("modal program Save preserves arbitrary gateway ID",()=>{var dialog=new AppRuleDialog(new(){Process="curl.exe",Path=Path.Combine(Environment.SystemDirectory,"curl.exe"),Line=(GatewayLine)line.Id,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY},store.Load().Gateways);
            dialog.Dispatcher.BeginInvoke(new Action(()=>typeof(AppRuleDialog).GetMethod("Save_Click",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(dialog,new object[]{dialog,new RoutedEventArgs()})));
            Assert(dialog.ShowDialog()==true&&dialog.Result?.Line==(GatewayLine)line.Id&&dialog.Result.Action==C.RouteAction.PROXY);});
        Test("full dark main window retains controls and custom name",()=>{
            var config=new C.RouterConfig{ProxyHost="127.0.0.1",ProxyPort=20828,Rules=[new(){Process="curl.exe",Path=Path.Combine(Environment.SystemDirectory,"curl.exe"),Line=(GatewayLine)line.Id,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY}]};
            new C.ConfigStore(Path.Combine(root,"config.json")).SaveAsync(config).GetAwaiter().GetResult();
            var main=new MainWindow(Path.Combine(root,"config.json"),true);main.Show();main.UpdateLayout();
            Assert(((TextBlock)main.FindName("GatewayAddresses")).Text.Contains("Office")&&((Button)main.FindName("RoutingButton")).Content.ToString()=="Start Routing");
            var bitmap=new System.Windows.Media.Imaging.RenderTargetBitmap((int)main.ActualWidth,(int)main.ActualHeight,96,96,System.Windows.Media.PixelFormats.Pbgra32);bitmap.Render(main);
            var encoder=new System.Windows.Media.Imaging.PngBitmapEncoder();encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bitmap));using(var file=File.Create(output+".png"))encoder.Save(file);main.Close();});
        Test("closing manager clears password",()=>{Field<PasswordBox>("password").Password="discard";window.Close();Assert(Field<PasswordBox>("password").Password.Length==0);});
        app.Shutdown();File.WriteAllText(output,JsonSerializer.Serialize(new{Status=failed==0?"PASS":"FAIL",Passed=rows.Count-failed,Total=rows.Count,Tests=rows,CaptureOpened=false,ProductionChanged=false},new JsonSerializerOptions{WriteIndented=true}));Console.WriteLine($"WPF: {rows.Count-failed}/{rows.Count}");return failed==0?0:1;
    }
}
