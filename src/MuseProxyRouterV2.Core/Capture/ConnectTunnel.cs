using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace MuseProxyRouterV2.Core.Capture;

// Adapted from the existing Redirector/ConnectTunnel: bounded headers, consumes
// exactly CONNECT headers and leaves all tunneled bytes opaque and untouched.
public static class ConnectTunnel
{
    public static async Task NegotiateAsync(Stream stream, string host, int port, CancellationToken token)
        => _ = await NegotiateStatusAsync(stream, host, port, token);
    public static async Task<int> NegotiateStatusAsync(Stream stream, string host, int port, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) || host.IndexOfAny(['/', '\\', '[', ']']) >= 0 || port is < 1 or > 65535) throw new ArgumentException("Invalid CONNECT target");
        if (host.Contains(':')) throw new NotSupportedException("IPv6 CONNECT targets are unsupported; no request was sent.");
        var authority = $"{host}:{port}";
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"), token);
        var header = new List<byte>(); var one = new byte[1];
        while (header.Count < 8192)
        {
            if (await stream.ReadAsync(one, token) == 0) throw new IOException("CONNECT response truncated");
            header.Add(one[0]);
            if (header.Count >= 4 && header[^4] == 13 && header[^3] == 10 && header[^2] == 13 && header[^1] == 10)
            {
                var line = Encoding.ASCII.GetString(header.ToArray()).Split("\r\n")[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var code = line.Length >= 2 && line[1].Length == 3 && line[1].All(char.IsAsciiDigit) && int.TryParse(line[1], out var parsed) ? parsed : 0;
                if (line.Length < 2 || (line[0] != "HTTP/1.1" && line[0] != "HTTP/1.0") || code is < 200 or > 299) throw new ConnectRejectedException(code);
                return code;
            }
        }
        throw new IOException("CONNECT header too large");
    }
    public static async Task<TimeSpan> TestAsync(string proxyHost, int proxyPort, CancellationToken token)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token); limit.CancelAfter(TimeSpan.FromSeconds(8));
        using var client = new TcpClient(); var watch = Stopwatch.StartNew();
        await client.ConnectAsync(proxyHost, proxyPort, limit.Token);
        await NegotiateAsync(client.GetStream(), "google.com", 443, limit.Token); return watch.Elapsed;
    }
    public static async Task<TcpClient> OpenAsync(RouterConfig config, IPEndPoint target, Action<string> status, CancellationToken token, Action<Exception>? failure = null, DiagnosticConnection? diagnostics = null, ProxyFailurePolicy policy = ProxyFailurePolicy.FAIL_OPEN_DIRECT, GatewayLine line = GatewayLine.Legacy)
    {
        RequireIPv4(target);
        var endpoint = DualLineRouting.Endpoint(config, line);
        if(line != GatewayLine.Legacy) policy = ProxyFailurePolicy.STRICT_PROXY;
        TcpClient? client = new();
        var stage = "UPSTREAM_CONNECTION";
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token); timeout.CancelAfter(TimeSpan.FromSeconds(4));
            diagnostics?.Event("UPSTREAM_CONNECT_START", "CONNECTING");
            await client.ConnectAsync(endpoint.Host, endpoint.Port, timeout.Token);
            diagnostics?.Event("UPSTREAM_TCP_CONNECTED", "CONNECTED");
            stage = "HTTPS_CONNECT";
            diagnostics?.Event("HTTPS_CONNECT_START", "NEGOTIATING");
            var result = await NegotiateStatusAsync(client.GetStream(), target.Address.ToString(), target.Port, timeout.Token);
            diagnostics?.Event("HTTPS_CONNECT_RESULT", "HTTP_" + result);
            diagnostics?.ProxyConnected(endpoint.Host, endpoint.Port);
            status("CONNECTED"); var success = client; client = null; return success;
        }
        catch (Exception ex) when ((ex is SocketException or IOException or OperationCanceledException) && !token.IsCancellationRequested)
        {
            client?.Dispose(); client = null;
            failure?.Invoke(ex);
            diagnostics?.Event(stage + "_FAILED", ex is OperationCanceledException ? "TIMEOUT" : "FAILED", ex);
            if (policy == ProxyFailurePolicy.STRICT_PROXY) {
                diagnostics?.Event("STRICT_PROXY_REJECTED", "NO_DIRECT_FALLBACK", ex);
                status("STRICT_PROXY_REJECTED"); throw;
            }
            diagnostics?.Fallback(ex);
            status("FAIL_OPEN_DIRECT");
            var direct = await OpenDirectAsync(target, token); diagnostics?.Event("DIRECT_CONNECTED", "CONNECTED"); return direct;
        }
        finally { client?.Dispose(); }
    }
    public static async Task<TcpClient> OpenDirectAsync(IPEndPoint target, CancellationToken token)
    {
        RequireIPv4(target);
        var direct = new TcpClient(AddressFamily.InterNetwork);
        try { using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token); timeout.CancelAfter(TimeSpan.FromSeconds(5)); await direct.ConnectAsync(target, timeout.Token); return direct; }
        catch { direct.Dispose(); throw; }
    }
    private static void RequireIPv4(IPEndPoint target)
    { if (target.AddressFamily != AddressFamily.InterNetwork) throw new NotSupportedException("IPv4 TCP only; no proxy or direct socket was opened."); }
    public static async Task RelayAsync(TcpClient inbound, TcpClient outbound, CancellationToken token, Action? progress = null, DiagnosticConnection? diagnostics = null)
    {
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(token);
        // Cancellation must also unblock native socket I/O; ordinary idle never cancels.
        using var cancellation = abort.Token.Register(() => { inbound.Dispose(); outbound.Dispose(); });
        foreach (var socket in new[] { inbound.Client, outbound.Client })
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 120);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 15);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 5);
        }
        var inboundStream = inbound.GetStream(); var outboundStream = outbound.GetStream();
        diagnostics?.MeasureRelay(); diagnostics?.Event("RELAY_STARTED", "FORWARDING");
        async Task Pump(Stream from, Stream to, Socket destination, bool fromClient)
        {
            try {
                var buffer = new byte[32768]; int count;
                while ((count = await from.ReadAsync(buffer, abort.Token)) != 0)
                { await to.WriteAsync(buffer.AsMemory(0, count), abort.Token); diagnostics?.Bytes(fromClient, count); progress?.Invoke(); }
                diagnostics?.Event(fromClient ? "CLIENT_HALF_CLOSE" : "UPSTREAM_HALF_CLOSE", "EOF");
                destination.Shutdown(SocketShutdown.Send);
            }
            catch (Exception ex) {
                // Record the direction and original socket error before cancellation
                // disposes the other socket. Do not label that cleanup as a second RST.
                if (!abort.IsCancellationRequested) diagnostics?.Event(fromClient ? "CLIENT_RELAY_FAILED" : "UPSTREAM_RELAY_FAILED", "ERROR", ex);
                await abort.CancelAsync(); throw;
            }
        }
        await Task.WhenAll(Pump(inboundStream, outboundStream, outbound.Client, true), Pump(outboundStream, inboundStream, inbound.Client, false));
    }
}

