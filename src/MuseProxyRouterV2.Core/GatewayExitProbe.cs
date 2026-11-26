using System.Net;
using System.Net.Sockets;
namespace MuseProxyRouterV2.Core;

public sealed record GatewayExitStatus(GatewayLine Line,string? IPv4=null,DateTimeOffset? LastSuccess=null,
    DateTimeOffset? LastChecked=null,bool Online=false,string Detail="Unavailable · Xray 未运行")
{
    public GatewayExitStatus Apply(string? ip,string detail,DateTimeOffset now)=>ip is null
        ? this with {Online=false,Detail=detail,LastChecked=now}
        : this with {IPv4=ip,Online=true,Detail="Online",LastSuccess=now,LastChecked=now};
    public string Display=>$"Gateway {Line} · {Detail} · {IPv4 ?? "—"}{(!Online && IPv4 is not null ? "（历史值）" : "")}\n最后检测：{LastChecked?.ToLocalTime().ToString("MM-dd HH:mm:ss") ?? "—"} · 最近成功：{LastSuccess?.ToLocalTime().ToString("MM-dd HH:mm:ss") ?? "—"}";
}
public static class GatewayExitProbe
{
    public static Uri Proxy(GatewayLine line)=>new(line switch {
        GatewayLine.A=>"http://127.0.0.1:20818",GatewayLine.B=>"http://127.0.0.1:20819",
        _=>throw new ArgumentOutOfRangeException(nameof(line))});
    public static async Task<(string? IPv4,string Detail)> QueryAsync(GatewayLine line,CancellationToken token=default)
        =>await QueryPortAsync(Proxy(line).Port,token).ConfigureAwait(false);
    public static async Task<(string? IPv4,string Detail)> QueryPortAsync(int port,CancellationToken token=default)
    {
        // Explicit per-line HTTP CONNECT proxy. Never consult system proxy or retry direct.
        using var handler=new HttpClientHandler {Proxy=new WebProxy($"http://127.0.0.1:{port}"){BypassProxyOnLocal=false},UseProxy=true,AllowAutoRedirect=false,UseCookies=false};
        return await QueryWithHandlerAsync(handler,token).ConfigureAwait(false);
    }
    internal static async Task<(string? IPv4,string Detail)> QueryWithHandlerAsync(HttpMessageHandler handler,CancellationToken token=default)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(8));
        using var http=new HttpClient(handler,false){Timeout=Timeout.InfiniteTimeSpan,MaxResponseContentBufferSize=256};
        try {
            using var response=await http.GetAsync("https://api4.ipify.org",timeout.Token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var text=(await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false)).Trim();
            if(!IsPublicIPv4(text))return(null,"Unavailable · 非公网 IPv4 响应");
            return(text,"Online");
        }catch(OperationCanceledException) when(!token.IsCancellationRequested){return(null,"Offline/Unavailable · 超时");}
        catch(HttpRequestException){return(null,"Offline/Unavailable · HTTPS 检测失败");}
    }
    internal static bool IsPublicIPv4(string text)
    {
        if(!IPAddress.TryParse(text,out var ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=text)return false;
        var b=ip.GetAddressBytes();
        return b[0] is >0 and <224 && b[0]!=10 && b[0]!=127 &&
            !(b[0]==100 && b[1] is >=64 and <=127) && !(b[0]==169 && b[1]==254) &&
            !(b[0]==172 && b[1] is >=16 and <=31) && !(b[0]==192 && (b[1]==168 || b[1]==0 || (b[1]==88 && b[2]==99))) &&
            !(b[0]==198 && (b[1] is 18 or 19 || (b[1]==51 && b[2]==100))) && !(b[0]==203 && b[1]==0 && b[2]==113);
    }
}
