using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using MuseProxyRouterV2.Core;
using ProcessRule=MuseProxyRouterV2.Core.Capture.ProcessRule;

namespace MuseProxyRouterV2.App;

public sealed class GatewayManagerWindow : Window
{
    private readonly GatewayCatalogStore store;
    private GatewayCatalog catalog;
    private readonly IReadOnlyList<ProcessRule> rules;
    private readonly ListBox list=new(){Height=140,DisplayMemberPath="Name"};
    private readonly TextBox name=new(),address=new(),port=new(){Text="15335"},user=new();
    private readonly PasswordBox password=new();
    private readonly TextBlock error=new(){TextWrapping=TextWrapping.Wrap,Foreground=Brushes.Salmon,Margin=new(0,10,0,0)};
    private GatewayEntry? selected;
    private readonly string vault;
    public GatewayManagerWindow(GatewayCatalogStore store,GatewayCatalog catalog,IReadOnlyList<ProcessRule> rules,string? vaultRoot=null)
    {
        this.store=store;this.catalog=catalog;this.rules=rules;
        vault=vaultRoot??Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MuseProxyRouter","GatewayVault");
        Title="Gateway 线路管理";Width=540;Height=690;MinHeight=560;WindowStartupLocation=WindowStartupLocation.CenterOwner;
        Background=new SolidColorBrush(Color.FromRgb(8,19,33));Foreground=Brushes.White;
        Resources.MergedDictionaries.Add(new ResourceDictionary{Source=new Uri("/MuseProxyRouterV2;component/Theme.xaml",UriKind.Relative)});
        var body=new StackPanel{Margin=new(24)};Content=new ScrollViewer{Content=body,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        body.Children.Add(new TextBlock{Text="Gateway 线路",FontSize=23,Margin=new(0,0,0,12)});
        body.Children.Add(new TextBlock{Text="修改在下一次手动 Start 生效。已有连接保持不变。",TextWrapping=TextWrapping.Wrap,Margin=new(0,0,0,12)});
        body.Children.Add(list);list.SelectionChanged+=(_,_)=>Select(list.SelectedItem as GatewayEntry);
        var actions=new StackPanel{Orientation=Orientation.Horizontal,Margin=new(0,8,0,12)};body.Children.Add(actions);
        Button Button(string text,RoutedEventHandler handler){var b=new Button{Content=text,Margin=new(0,0,8,0)};b.Click+=handler;return b;}
        actions.Children.Add(Button("添加线路",(_,_)=>{list.SelectedItem=null;Select(null);}));
        actions.Children.Add(Button("删除所选",(_,_)=>Delete()));
        void Field(string label,Control input){body.Children.Add(new TextBlock{Text=label,Margin=new(0,8,0,4)});body.Children.Add(input);}
        Field("名称",name);Field("Gateway IPv4",address);Field("SOCKS5 端口",port);Field("用户名",user);Field("密码（编辑时留空保留原密码）",password);
        body.Children.Add(error);
        var bottom=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right,Margin=new(0,16,0,0)};
        bottom.Children.Add(Button("保存线路",(_,_)=>Save()));bottom.Children.Add(Button("完成",(_,_)=>Close()));body.Children.Add(bottom);
        Refresh();Closed+=(_,_)=>password.Clear();
    }
    private void Refresh(){list.ItemsSource=null;list.ItemsSource=catalog.Gateways.ToArray();}
    private void Select(GatewayEntry? entry)
    {
        selected=entry;password.Clear();error.Text="";name.Text=entry?.Name??"";address.Text=entry?.Address??"";port.Text=(entry?.Port??15335).ToString();user.Text="";
        if(entry is not null)try{user.Text=ConfiguredGatewaySecrets.Load(entry).User;}catch(Exception e){error.Text=$"原凭据不可读取（{e.GetType().Name}）；请重新输入用户名及密码。其他线路不受影响。";}
    }
    private void Save()
    {
        try{
            if(!int.TryParse(port.Text,out var number))throw new InvalidDataException("端口必须为数字。");
            var id=selected?.Id??catalog.NextId;
            if(catalog.Gateways.Any(g=>g.Id!=id&&g.Name.Equals(name.Text.Trim(),StringComparison.OrdinalIgnoreCase)))throw new InvalidDataException("线路名称已存在。");
            GatewayEntry entry;
            if(selected is not null && password.Password.Length==0 && selected.Address==address.Text.Trim() && selected.Port==number && user.Text==ConfiguredGatewaySecrets.Load(selected).User)
                entry=selected with {Name=name.Text.Trim()};
            else {
                var pass=password.Password;
                if(pass.Length==0&&selected is not null)pass=ConfiguredGatewaySecrets.Load(selected).Password;
                entry=ConfiguredGatewaySecrets.SaveNew(id,name.Text,address.Text,number,new(user.Text,pass),vault);
            }
            entry.Validate();var next=new GatewayCatalog{NextId=selected is null?catalog.NextId+1:catalog.NextId,Gateways=catalog.Gateways.Where(g=>g.Id!=id).Append(entry).ToList()};
            store.Save(next);catalog=next;password.Clear();Refresh();list.SelectedItem=entry;error.Text="已保存；下一次手动 Start 生效。旧凭据未覆盖。";
        }catch(Exception e){error.Text=e is InvalidDataException?e.Message:$"保存失败：{e.GetType().Name}。当前运行线路及旧凭据未修改。";}
    }
    private void Delete()
    {
        if(selected is null)return;
        try{
            var next=new GatewayCatalog{NextId=catalog.NextId,Gateways=catalog.Gateways.ToList()};next.Remove(selected.Id,rules);
            if(MessageBox.Show(this,$"删除线路“{selected.Name}”？加密历史凭据将保留以便恢复。","确认删除",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
            store.Save(next);catalog=next;Refresh();Select(null);
        }catch(Exception e){error.Text=e is InvalidOperationException?e.Message:$"删除失败：{e.GetType().Name}";}
    }
}
