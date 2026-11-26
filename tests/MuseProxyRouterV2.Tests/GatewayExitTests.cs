using System.Net;
using MuseProxyRouterV2.Core;
static class GatewayExitTests
{
    sealed class Reply(string text,HttpStatusCode status=HttpStatusCode.OK):HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
        {
            if(request.RequestUri!.ToString()!="https://api4.ipify.org/")throw new Exception("unexpected endpoint");
            return Task.FromResult(new HttpResponseMessage(status){Content=new StringContent(text)});
        }
    }
    sealed class Pending:HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){await Task.Delay(Timeout.Infinite,token);throw new Exception();}
    }
    public static void Run(Action<string,Action> test,Action<bool> check)
    {
        test("exit probe uses separate explicit loopback proxies",()=>{check(GatewayExitProbe.Proxy(GatewayLine.A).Port==20818 && GatewayExitProbe.Proxy(GatewayLine.B).Port==20819);try{GatewayExitProbe.Proxy(GatewayLine.Legacy);throw new Exception();}catch(ArgumentOutOfRangeException){}});
        test("exit response accepts public canonical IPv4 only",()=>{foreach(var value in new[]{"127.0.0.1","10.0.0.1","192.168.1.1","100.64.0.1","203.0.113.1","198.51.100.1","224.1.1.1","::1","2001:4860:4860::8888","<html>","2130706433"})check(!GatewayExitProbe.IsPublicIPv4(value));check(GatewayExitProbe.IsPublicIPv4("38.126.114.137"));});
        test("exit HTTPS success and invalid payload rejection",()=>{using var ok=new Reply("38.126.114.137");check(GatewayExitProbe.QueryWithHandlerAsync(ok).GetAwaiter().GetResult().IPv4=="38.126.114.137");using var bad=new Reply("192.168.1.1");check(GatewayExitProbe.QueryWithHandlerAsync(bad).GetAwaiter().GetResult().IPv4 is null);});
        test("exit failed HTTP is unavailable without retry",()=>{using var h=new Reply("secret",HttpStatusCode.BadGateway);var r=GatewayExitProbe.QueryWithHandlerAsync(h).GetAwaiter().GetResult();check(r.IPv4 is null && !r.Detail.Contains("secret"));});
        test("exit offline retains historical IP and success time",()=>{var now=DateTimeOffset.UtcNow;var first=new GatewayExitStatus(GatewayLine.A).Apply("38.126.114.137","Online",now);var failed=first.Apply(null,"Offline",now.AddMinutes(1));check(!failed.Online && failed.IPv4==first.IPv4 && failed.LastSuccess==now && failed.LastChecked>now && failed.Display.Contains("历史值"));});
        test("exit cancellation and independent completion do not block",()=>{
            using var h=new Pending();using var cancel=new CancellationTokenSource();var pending=GatewayExitProbe.QueryWithHandlerAsync(h,cancel.Token);check(!pending.IsCompleted);
            using var ok=new Reply("23.165.184.155");check(GatewayExitProbe.QueryWithHandlerAsync(ok).GetAwaiter().GetResult().IPv4=="23.165.184.155");cancel.Cancel();try{pending.GetAwaiter().GetResult();throw new Exception();}catch(OperationCanceledException){}
        });
    }
}
