using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using MuseProxyRouterV2.Core;
using MuseProxyRouterV2.Core.Capture;

internal static class UdpRoutingTests
{
    private static readonly VerifiedProcessIdentity Chrome=new(100,1000,@"C:\Fixture\chrome.exe"),Edge=new(101,1001,@"C:\Fixture\msedge.exe"),Other=new(102,1002,@"C:\Fixture\other.exe");
    private static readonly FlowKey A=new(IPAddress.Parse("192.0.2.1"),42001,IPAddress.Parse("198.51.100.1"),443),B=A with{LocalPort=42002};
    private static void Check(bool ok){if(!ok)throw new InvalidOperationException("Assertion failed");}
    private static async Task Until(Func<bool> condition){using var timeout=new CancellationTokenSource(6000);while(!condition())await Task.Delay(10,timeout.Token);}
    private static byte[] Wire(FlowKey key,string text="ping",bool fragment=false)
    {
        var payload=Encoding.ASCII.GetBytes(text);var bytes=new byte[28+payload.Length];bytes[0]=0x45;bytes[8]=64;bytes[9]=17;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(2),(ushort)bytes.Length);if(fragment)bytes[6]=0x20;
        key.Local.GetAddressBytes().CopyTo(bytes,12);key.Remote.GetAddressBytes().CopyTo(bytes,16);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(20),(ushort)key.LocalPort);BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(22),(ushort)key.RemotePort);BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(24),(ushort)(8+payload.Length));payload.CopyTo(bytes,28);return bytes;
    }
    private sealed class Capture : IPacketCapture
    {
        private readonly BlockingCollection<byte[]> incoming=[];private int open=1;
        internal readonly ConcurrentQueue<(byte[] Bytes,byte[] Address)> Sent=[];
        internal int Checksummed;public bool IsOpen=>Volatile.Read(ref open)==1;
        internal void Push(byte[] bytes)=>incoming.Add(bytes);
        public uint Receive(byte[] packet,byte[] address){var bytes=incoming.Take();if(bytes.Length==0)throw new System.ComponentModel.Win32Exception(995);bytes.CopyTo(packet,0);BinaryPrimitives.WriteUInt32LittleEndian(address.AsSpan(8),1u<<17);return (uint)bytes.Length;}
        public void Send(byte[] packet,uint length,byte[] address)=>Sent.Enqueue((packet.AsSpan(0,(int)length).ToArray(),address.ToArray()));
        public void Checksums(byte[] packet,uint length,byte[] address)=>Interlocked.Increment(ref Checksummed);
        public void Shutdown()=>incoming.Add([]);
        public void Dispose(){if(Interlocked.Exchange(ref open,0)==1)incoming.Add([]);}
    }
    private sealed class Fixture : IAsyncDisposable
    {
        internal Capture Capture {get;private set;}=new();internal readonly NetworkDiagnostics Diagnostics=new(new(Path.Combine(Path.GetTempPath(),"MuseUdp-"+Guid.NewGuid().ToString("N"))));
        internal readonly Router Router;internal Func<FlowKey,VerifiedProcessIdentity> Lookup=k=>k.LocalPort==A.LocalPort?Chrome:Edge;
        internal Fixture(Proxy a,Proxy b,TimeSpan? idle=null,GatewayCredential? credential=null,bool missingB=false,VerifiedProcessIdentity? control=null)
        {
            var config=new RouterConfig{ProxyHost="127.0.0.1",ProxyPort=20828,Rules=[new(){Process=Chrome.Process,Path=Chrome.Path,Line=(GatewayLine)3,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY},new(){Process=Edge.Process,Path=Edge.Path,Line=(GatewayLine)4,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};
            if(control is not null){config.ControlProcesses=[control];config.Rules.Add(new(){Process=control.Process,Path=control.Path,Line=(GatewayLine)3,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY});}
            config.UdpGateways[(GatewayLine)3]=new(IPAddress.Loopback,a.Port,credential??new("fixture","ephemeral"));
            if(!missingB)config.UdpGateways[(GatewayLine)4]=new(IPAddress.Loopback,b.Port,new("fixture","ephemeral"));
            Router=new(config,_=>{},null,Diagnostics,new RouterRuntime{RequiresAdministrator=false,Snapshot=()=>[],IdentifyUdp=k=>Lookup(k),OpenCapture=_=>Capture.IsOpen?Capture:Capture=new(),UdpIdleTimeout=idle??TimeSpan.FromSeconds(60)},shared:true);
        }
        internal bool Has(string name)=>Diagnostics.Snapshot().Recent.Any(e=>e.Event==name);
        public async ValueTask DisposeAsync(){await Router.DisposeAsync();await Diagnostics.DisposeAsync();}
    }
    private sealed class Proxy : IAsyncDisposable
    {
        private readonly TcpListener listener=new(IPAddress.Loopback,0);private readonly CancellationTokenSource cancel=new();private readonly Task loop;
        private readonly ConcurrentDictionary<int,TcpClient> controls=[];private readonly ConcurrentBag<Task> sessions=[];private int next;
        internal readonly int Port;internal int Received,Active,Closed;internal bool Anonymous,WrongTarget,Stalled,FragmentReply,ForeignRelay,ZeroRelay;internal TaskCompletionSource? Hold;
        internal IPEndPoint? ClientEndpoint;internal UdpClient? LastRelay;private readonly byte tag;
        internal Proxy(char tag){this.tag=(byte)tag;listener.Start();Port=((IPEndPoint)listener.LocalEndpoint).Port;loop=Task.Run(async()=>{
            try{while(!cancel.IsCancellationRequested){var tcp=await listener.AcceptTcpClientAsync(cancel.Token);var id=Interlocked.Increment(ref next);controls[id]=tcp;sessions.Add(Serve(id,tcp));}}
            catch(Exception e)when(e is SocketException or OperationCanceledException or ObjectDisposedException){}
        });}
        private async Task Serve(int id,TcpClient tcp)
        {
            Interlocked.Increment(ref Active);using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(cancel.Token);using var relay=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
            Task receiver=Task.CompletedTask;
            try {
                var stream=tcp.GetStream();var greeting=new byte[2];await stream.ReadExactlyAsync(greeting,lifetime.Token);var methods=new byte[greeting[1]];await stream.ReadExactlyAsync(methods,lifetime.Token);
                if(Stalled)await Task.Delay(Timeout.Infinite,lifetime.Token);
                await stream.WriteAsync(new byte[]{5,(byte)(Anonymous?0:2)},lifetime.Token);if(Anonymous)return;
                var auth=new byte[2];await stream.ReadExactlyAsync(auth,lifetime.Token);var user=new byte[auth[1]];await stream.ReadExactlyAsync(user,lifetime.Token);var n=new byte[1];await stream.ReadExactlyAsync(n,lifetime.Token);var password=new byte[n[0]];await stream.ReadExactlyAsync(password,lifetime.Token);
                var valid=auth[0]==1&&Encoding.UTF8.GetString(user)=="fixture"&&Encoding.UTF8.GetString(password)=="ephemeral";
                await stream.WriteAsync(new byte[]{1,(byte)(valid?0:1)},lifetime.Token);if(!valid)return;
                var request=new byte[10];await stream.ReadExactlyAsync(request,lifetime.Token);Check(request[0]==5&&request[1]==3&&request[3]==1);
                var response=new byte[]{5,0,0,1,127,0,0,1,0,0};if(ForeignRelay)response[7]=2;if(ZeroRelay)Array.Clear(response,4,4);BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(8),(ushort)((IPEndPoint)relay.Client.LocalEndPoint!).Port);await stream.WriteAsync(response,lifetime.Token);
                LastRelay=relay;
                receiver=Task.Run(async()=>{while(!lifetime.IsCancellationRequested){var packet=await relay.ReceiveAsync(lifetime.Token);
                    if(!packet.RemoteEndPoint.Address.Equals(((IPEndPoint)tcp.Client.RemoteEndPoint!).Address)||packet.Buffer.Length<10)continue;
                    ClientEndpoint=packet.RemoteEndPoint;Interlocked.Increment(ref Received);if(Hold is not null)await Hold.Task.WaitAsync(lifetime.Token);
                    var reply=new byte[packet.Buffer.Length+1];packet.Buffer.AsSpan(0,10).CopyTo(reply);reply[10]=tag;packet.Buffer.AsSpan(10).CopyTo(reply.AsSpan(11));if(WrongTarget)reply[4]^=1;if(FragmentReply)reply[2]=1;
                    await relay.SendAsync(reply,packet.RemoteEndPoint,lifetime.Token);
                }});
                await stream.ReadAsync(new byte[1],lifetime.Token);
            }catch(Exception e)when(e is IOException or SocketException or OperationCanceledException or ObjectDisposedException){}
            finally{lifetime.Cancel();try{await receiver;}catch(Exception){}controls.TryRemove(id,out _);tcp.Dispose();Interlocked.Decrement(ref Active);Interlocked.Increment(ref Closed);}
        }
        internal void CloseControls(){foreach(var tcp in controls.Values)tcp.Dispose();}
        internal void Stop(){listener.Stop();CloseControls();}
        public async ValueTask DisposeAsync(){cancel.Cancel();Stop();await loop;await Task.WhenAll(sessions);cancel.Dispose();}
    }
    internal static async Task<int> RunAsync()
    {
        var passed=0;var total=0;
        async Task Test(string name,Func<Task> run){total++;try{await run();passed++;Console.WriteLine("PASS UDP "+name);}catch(Exception error){Console.WriteLine("FAIL UDP "+name+": "+error);}}
        Task Sync(Action action){action();return Task.CompletedTask;}
        await Test("new IPv4 UDP filter compiles without opening a capture handle",()=>Sync(()=>CaptureFilterValidation.Compile(SharedCapture.Filter)));
        await Test("filter includes all IPv4 UDP fragments but excludes IPv6",()=>Sync(()=>{
            var address=new byte[80];BinaryPrimitives.WriteUInt32LittleEndian(address.AsSpan(8),1u<<17);
            foreach(var fragment in new[]{false,true}){var packet=Wire(A,fragment:fragment);Check(Native.WinDivertHelperEvalFilter(SharedCapture.Filter,packet,(uint)packet.Length,address));}
            var later=Wire(A);later[7]=1;Check(Native.WinDivertHelperEvalFilter(SharedCapture.Filter,later,(uint)later.Length,address));
            var ipv6=new byte[48];ipv6[0]=0x60;ipv6[5]=8;ipv6[6]=17;ipv6[7]=64;ipv6[8]=0x20;ipv6[24]=0x20;ipv6[40]=1;ipv6[42]=1;ipv6[45]=8;
            Check(!Native.WinDivertHelperEvalFilter(SharedCapture.Filter,ipv6,(uint)ipv6.Length,address));
        }));
        await Test("UDP packet roundtrip and fragments rejected",()=>Sync(()=>{
            var wire=Wire(A);var p=UdpPacket.Parse(wire,wire.Length,new byte[80])!;Check(p.Key==A&&Encoding.ASCII.GetString(p.Payload)=="ping");
            var reply=p.Reply(p.Payload);var decoded=UdpPacket.Parse(reply,reply.Length,new byte[80])!;Check(decoded.Key.Local.Equals(A.Remote)&&decoded.Key.Remote.Equals(A.Local)&&decoded.Key.LocalPort==A.RemotePort&&decoded.Key.RemotePort==A.LocalPort);
            var fragment=Wire(A,fragment:true);Check(UdpPacket.IsUdp(fragment,fragment.Length)&&UdpPacket.Parse(fragment,fragment.Length,new byte[80]) is null);
        }));
        await Test("generated reply checksums validated by native helper without injection",()=>Sync(()=>{
            var packet=Wire(A,"odd");var reply=UdpPacket.Parse(packet,packet.Length,new byte[80])!.Reply("odd"u8.ToArray());
            Check(Native.WinDivertHelperCalcChecksums(reply,(uint)reply.Length,new byte[80],0));
            int Sum(byte[] b){var sum=0;for(var i=0;i<b.Length;i+=2)sum+=(b[i]<<8)+(i+1<b.Length?b[i+1]:0);while(sum>65535)sum=(sum&65535)+(sum>>16);return sum;}
            Check(Sum(reply[..20])==65535);var pseudo=new byte[12+reply.Length-20];reply.AsSpan(12,8).CopyTo(pseudo);pseudo[9]=17;BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10),(ushort)(reply.Length-20));reply.AsSpan(20).CopyTo(pseudo.AsSpan(12));Check(Sum(pseudo)==65535);
        }));
        await Test("native UDP owner identifies an owned wildcard-bound socket",()=>Sync(()=>{
            using var socket=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);socket.Bind(new IPEndPoint(IPAddress.Any,0));
            var identity=Native.UdpIdentity(A with{Local=IPAddress.Loopback,LocalPort=((IPEndPoint)socket.LocalEndPoint!).Port});Check(identity.Pid==Environment.ProcessId&&identity.Valid);
        }));
        await Test("UDP shared port ambiguity is rejected rather than first-owner chosen",()=>Sync(()=>{
            var table=new byte[28];BinaryPrimitives.WriteInt32LittleEndian(table,2);
            foreach(var row in new[]{4,16}){BinaryPrimitives.WriteUInt16BigEndian(table.AsSpan(row+4),(ushort)A.LocalPort);BinaryPrimitives.WriteInt32LittleEndian(table.AsSpan(row+8),row==4?100:101);}
            var rejected=false;try{Native.UdpOwnerFromTable(A,table);}catch(InvalidOperationException){rejected=true;}Check(rejected);
        }));
        await Test("Chrome and Edge use separate authenticated UDP relays and reverse mapping",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();
            f.Capture.Push(Wire(A));f.Capture.Push(Wire(B));await Until(()=>f.Capture.Sent.Count==2);
            Check(a.Received==1&&b.Received==1&&f.Router.ActiveUdpSessions==2&&f.Capture.Checksummed==2);
            foreach(var item in f.Capture.Sent){var p=UdpPacket.Parse(item.Bytes,item.Bytes.Length,item.Address)!;Check(p.Key.Remote.Equals(A.Local)&&p.Key.LocalPort==443&&((BinaryPrimitives.ReadUInt32LittleEndian(item.Address.AsSpan(8))>>17)&1)==0);
                Check(Encoding.ASCII.GetString(p.Payload)==(p.Key.RemotePort==A.LocalPort?"Aping":"Bping"));}
            Check(f.Router.Running&&f.Diagnostics.LastCoreFault is null&&f.Diagnostics.Snapshot().DirectFallbacks==0);
        });
        await Test("opaque 1200-byte QUIC-shaped payload survives without content parsing",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();var bytes=Wire(A,new string('\0',1200));
            new Random(42).NextBytes(bytes.AsSpan(28));bytes[28]=0xc0;BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(29),1);f.Capture.Push(bytes);await Until(()=>f.Capture.Sent.Count==1);
            Check(f.Capture.Sent.Single().Bytes.AsSpan(29).SequenceEqual(bytes.AsSpan(28)));
        });
        foreach(var line in new[]{3,4})await Test("line "+line+" TCP control failure refuses without affecting other UDP line",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();
            (line==3?a:b).Stop();f.Capture.Push(Wire(line==3?A:B));f.Capture.Push(Wire(line==3?B:A));await Until(()=>f.Has("UDP_ASSOCIATION_CLOSED")&&f.Capture.Sent.Count==1);
            var result=Encoding.ASCII.GetString(f.Capture.Sent.Single().Bytes.AsSpan(28));Check(result==(line==3?"Bping":"Aping")&&f.Router.Running&&f.Diagnostics.Snapshot().DirectFallbacks==0);
        });
        await Test("unknown UDP rejected, known unconfigured remains direct",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b);f.Lookup=k=>k.LocalPort==A.LocalPort?throw new System.ComponentModel.Win32Exception(5):Other;
            await f.Router.StartAsync();f.Capture.Push(Wire(A));f.Capture.Push(Wire(B));await Until(()=>f.Capture.Sent.Count==1);await Task.Delay(50);
            Check(a.Received==0&&b.Received==0&&f.Router.ActiveUdpSessions==0&&f.Capture.Sent.Single().Bytes.SequenceEqual(Wire(B))&&f.Router.Running);
        });
        await Test("verified managed UDP control traffic bypasses without recursive association",async()=>{
            var identity=new VerifiedProcessIdentity(500,5000,@"C:\Owned\xray.exe");await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b,control:identity);f.Lookup=_=>identity;
            await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);Check(f.Capture.Sent.Single().Bytes.SequenceEqual(Wire(A))&&a.Received==0&&f.Router.ActiveUdpSessions==0);
        });
        await Test("missing line refuses instead of Legacy or direct",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b,missingB:true);await f.Router.StartAsync();f.Capture.Push(Wire(B));await Until(()=>f.Has("UDP_STRICT_REJECTED_UNAVAILABLE_LINE"));Check(f.Capture.Sent.IsEmpty&&a.Received==0&&f.Router.Running);
        });
        await Test("stalled B handshake does not serialize or block A",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B'){Stalled=true};await using var f=new Fixture(a,b);await f.Router.StartAsync();f.Capture.Push(Wire(B));await Until(()=>b.Active==1);
            f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);Check(Encoding.ASCII.GetString(f.Capture.Sent.Single().Bytes.AsSpan(28))=="Aping"&&f.Router.ActiveUdpSessions==2);
            await Until(()=>f.Has("UDP_ASSOCIATION_CLOSED"));Check(f.Capture.Sent.Count==1&&f.Router.Running);
        });
        await Test("bounded queue and cancellation while handshake is pending release all bytes",async()=>{
            await using var a=new Proxy('A'){Stalled=true};await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();
            for(var i=0;i<30;i++)f.Capture.Push(Wire(A));await Until(()=>f.Has("UDP_STRICT_REJECTED_QUEUE"));
            var state=(UdpDataplane)typeof(Router).GetField("udp",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!.GetValue(f.Router)!;
            Check(state.QueuedBytes<=16*4&&f.Capture.Sent.IsEmpty);f.Capture.Push(Wire(B));await Until(()=>f.Capture.Sent.Count==1);Check(Encoding.ASCII.GetString(f.Capture.Sent.Single().Bytes.AsSpan(28))=="Bping");
            await f.Router.StopAsync();Check(state.Count==0&&state.QueuedBytes==0);
        });
        foreach(var anonymous in new[]{false,true})await Test(anonymous?"anonymous SOCKS server is refused":"wrong SOCKS authentication fails closed",async()=>{
            await using var a=new Proxy('A'){Anonymous=anonymous};await using var b=new Proxy('B');await using var f=new Fixture(a,b,credential:new("fixture","wrong"));await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>f.Has("UDP_ASSOCIATION_CLOSED"));Check(f.Capture.Sent.IsEmpty&&a.Received==0&&f.Router.Running);
        });
        await Test("relay cannot change the original destination tuple",async()=>{
            await using var a=new Proxy('A'){WrongTarget=true};await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>f.Has("UDP_REPLY_TARGET_REJECTED"));Check(f.Capture.Sent.IsEmpty);
            a.WrongTarget=false;f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);Check(f.Router.Running);
        });
        await Test("foreign relay endpoint is refused and zero bind resolves only to gateway",async()=>{
            await using var a=new Proxy('A'){ForeignRelay=true};await using var b=new Proxy('B'){ZeroRelay=true};await using var f=new Fixture(a,b);await f.Router.StartAsync();f.Capture.Push(Wire(A));f.Capture.Push(Wire(B));
            await Until(()=>f.Has("UDP_ASSOCIATION_CLOSED")&&f.Capture.Sent.Count==1);Check(Encoding.ASCII.GetString(f.Capture.Sent.Single().Bytes.AsSpan(28))=="Bping"&&a.Received==0);
        });
        await Test("SOCKS fragment reply is ignored without stopping good association",async()=>{
            await using var a=new Proxy('A'){FragmentReply=true};await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>a.Received==1);await Task.Delay(60);Check(f.Capture.Sent.IsEmpty);
            a.FragmentReply=false;f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);Check(f.Router.Running);
        });
        await Test("PID reuse between send and reply rejects late return",async()=>{
            var hold=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);await using var a=new Proxy('A'){Hold=hold};await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>a.Received==1);
            f.Lookup=_=>Chrome with{CreationTime=2000};hold.SetResult();await Until(()=>f.Router.ActiveUdpSessions==0);Check(f.Capture.Sent.IsEmpty&&f.Router.Running);
        });
        await Test("TCP association close and idle timeout release relays",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b,idle:TimeSpan.FromMilliseconds(150));await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);
            await Until(()=>f.Router.ActiveUdpSessions==0&&a.Active==0);f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==2);a.CloseControls();await Until(()=>f.Router.ActiveUdpSessions==0);
            Check(f.Router.Running&&f.Diagnostics.LastCoreFault is null);
        });
        await Test("fragmented UDP never passes through as direct",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b);f.Lookup=_=>Other;await f.Router.StartAsync();f.Capture.Push(Wire(A,fragment:true));await Until(()=>f.Has("UDP_REJECTED"));Check(f.Capture.Sent.IsEmpty&&f.Router.Running);
        });
        await Test("Stop and manual Start release sockets, mappings and generations",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);var endpoint=a.ClientEndpoint!;
            await f.Router.StopAsync();await Until(()=>a.Active==0);using(var canary=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp)){canary.ExclusiveAddressUse=true;canary.Bind(endpoint);}
            Check(f.Router.ActiveUdpSessions==0&&f.Router.OpenCaptureHandles==0);
            await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);Check(f.Router.Running);
        });
        await Test("critical capture failure still cancels UDP workers and closes controls",async()=>{
            await using var a=new Proxy('A');await using var b=new Proxy('B');await using var f=new Fixture(a,b);await f.Router.StartAsync();f.Capture.Push(Wire(A));await Until(()=>f.Capture.Sent.Count==1);
            f.Capture.Push([]);await Until(()=>f.Router.State==DataplaneState.FAULTED&&f.Router.ActiveUdpSessions==0&&a.Active==0);Check(f.Router.OpenCaptureHandles==0);
        });
        Console.WriteLine($"UDP_RESULT {passed}/{total}; Capture=FAKE; Gateway=LOOPBACK_SOCKS5; RealQuic=NOT_RUN; ProductionTouched=NO");return passed==total?0:1;
    }
}
