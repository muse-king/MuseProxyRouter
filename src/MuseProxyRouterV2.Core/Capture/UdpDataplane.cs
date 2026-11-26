using System.Diagnostics;
using System.Net;
using System.Threading.Channels;

namespace MuseProxyRouterV2.Core.Capture;

internal sealed class UdpDataplane : IAsyncDisposable
{
    private readonly object gate=new();private readonly Dictionary<FlowKey,Session> sessions=[];private readonly HashSet<Session> workers=[];
    private readonly Dictionary<GatewayLine,int> queuedByLine=[];
    private readonly IReadOnlyDictionary<GatewayLine,UdpGateway> gateways;
    private readonly Func<FlowKey,FlowRoute> owner;private readonly Action<byte[],byte[]> inject;private readonly Action<string,Exception?> log;
    private readonly TimeSpan idleTimeout;private readonly CancellationToken stop;private bool closing;private int queuedBytes;
    internal int Count {get{lock(gate)return sessions.Count;}}
    internal int QueuedBytes {get{lock(gate)return queuedBytes;}}
    internal UdpDataplane(IReadOnlyDictionary<GatewayLine,UdpGateway> gateways,Func<FlowKey,FlowRoute> owner,Action<byte[],byte[]> inject,
        Action<string,Exception?> log,CancellationToken stop,TimeSpan idleTimeout)
    {this.gateways=gateways;this.owner=owner;this.inject=inject;this.log=log;this.stop=stop;this.idleTimeout=idleTimeout;}
    internal void Submit(UdpPacket packet,FlowRoute route)
    {
        lock(gate) {
            if(closing||stop.IsCancellationRequested)return;
            var line=route.Line==GatewayLine.Legacy?GatewayLine.A:route.Line;
            if(!gateways.TryGetValue(line,out var gateway)){log("UDP_STRICT_REJECTED_UNAVAILABLE_LINE",null);return;}
            if(sessions.TryGetValue(packet.Key,out var old)&&!old.Same(route)){old.Cancel();sessions.Remove(packet.Key);}
            if(!sessions.TryGetValue(packet.Key,out var session)) {
                if(workers.Count>=128||workers.Count(s=>s.Line==line)>=64){log("UDP_STRICT_REJECTED_CAPACITY",null);return;}
                session=new(this,packet,route,gateway);sessions.Add(packet.Key,session);workers.Add(session);session.Start();
            }
            var lineBytes=queuedByLine.GetValueOrDefault(line);
            if(queuedBytes+packet.Payload.Length>4*1024*1024||lineBytes+packet.Payload.Length>2*1024*1024){log("UDP_STRICT_REJECTED_QUEUE",null);return;}
            queuedBytes+=packet.Payload.Length;
            queuedByLine[line]=lineBytes+packet.Payload.Length;
            if(!session.Queue.Writer.TryWrite(packet.Payload)){Release(line,packet.Payload.Length);log("UDP_STRICT_REJECTED_QUEUE",null);}
        }
    }
    internal void Revoke(FlowKey key){lock(gate){if(sessions.Remove(key,out var old))old.Cancel();}}
    private void Release(GatewayLine line,int bytes){lock(gate){queuedBytes-=bytes;queuedByLine[line]=queuedByLine.GetValueOrDefault(line)-bytes;if(queuedByLine[line]==0)queuedByLine.Remove(line);}}
    private void Finished(Session session){lock(gate){if(sessions.TryGetValue(session.Packet.Key,out var current)&&ReferenceEquals(session,current))sessions.Remove(session.Packet.Key);workers.Remove(session);}}
    public async ValueTask DisposeAsync()
    {
        Session[] pending;lock(gate){closing=true;pending=workers.ToArray();foreach(var session in pending)session.Cancel();}
        await Task.WhenAll(pending.Select(s=>s.Completion));
    }
    private sealed class Session
    {
        internal readonly UdpPacket Packet;private readonly FlowRoute identity;private readonly UdpGateway gateway;private readonly UdpDataplane owner;
        internal readonly Channel<byte[]> Queue=Channel.CreateBounded<byte[]>(16);private readonly CancellationTokenSource cancel;
        private long activity=Stopwatch.GetTimestamp();internal Task Completion {get;private set;}=Task.CompletedTask;
        internal GatewayLine Line=>identity.Line==GatewayLine.Legacy?GatewayLine.A:identity.Line;
        internal Session(UdpDataplane owner,UdpPacket packet,FlowRoute identity,UdpGateway gateway)
        {this.owner=owner;Packet=packet;this.identity=identity;this.gateway=gateway;cancel=CancellationTokenSource.CreateLinkedTokenSource(owner.stop);}
        internal bool Same(FlowRoute route)=>route.Action==RouteAction.PROXY&&!route.Blocked&&route.Line==identity.Line&&route.Pid==identity.Pid&&route.OwnerCreationTime==identity.OwnerCreationTime&&route.OwnerPath.Equals(identity.OwnerPath,StringComparison.OrdinalIgnoreCase);
        internal void Start()=>Completion=RunAsync();
        internal void Cancel(){cancel.Cancel();Queue.Writer.TryComplete();}
        private async Task RunAsync()
        {
            SocksUdpAssociation? association=null;Task[] tasks=[];
            try {
                association=await SocksUdpAssociation.OpenAsync(gateway,cancel.Token);owner.log("UDP_ASSOCIATION_READY",null);
                tasks=[Send(association),Receive(association),association.WatchControlAsync(cancel.Token),Idle()];
                await await Task.WhenAny(tasks);
            } catch(Exception error) when(error is not OutOfMemoryException) {if(!cancel.IsCancellationRequested)owner.log("UDP_ASSOCIATION_CLOSED",error);}
            finally {
                Cancel();association?.Dispose();
                try{await Task.WhenAll(tasks);}catch(Exception){}
                while(Queue.Reader.TryRead(out var payload))owner.Release(Line,payload.Length);
                owner.Finished(this);cancel.Dispose();
            }
        }
        private async Task Send(SocksUdpAssociation association)
        {
            await foreach(var payload in Queue.Reader.ReadAllAsync(cancel.Token)){
                owner.Release(Line,payload.Length);
                if(!Same(owner.owner(Packet.Key)))throw new IOException("UDP owner changed before send");
                await association.SendAsync(new IPEndPoint(Packet.Key.Remote,Packet.Key.RemotePort),payload,cancel.Token);
                Interlocked.Exchange(ref activity,Stopwatch.GetTimestamp());
            }
        }
        private async Task Receive(SocksUdpAssociation association)
        {
            while(!cancel.IsCancellationRequested){
                var reply=await association.ReceiveAsync(cancel.Token);if(reply is not { } datagram)continue;
                if(!datagram.Source.Address.Equals(Packet.Key.Remote)||datagram.Source.Port!=Packet.Key.RemotePort){owner.log("UDP_REPLY_TARGET_REJECTED",null);continue;}
                if(!Same(owner.owner(Packet.Key)))throw new IOException("UDP reply owner changed");
                cancel.Token.ThrowIfCancellationRequested();owner.inject(Packet.Reply(datagram.Payload),Packet.InboundAddress());
                Interlocked.Exchange(ref activity,Stopwatch.GetTimestamp());
            }
        }
        private async Task Idle()
        {
            var interval=TimeSpan.FromMilliseconds(Math.Clamp(owner.idleTimeout.TotalMilliseconds/2,20,1000));
            while(true){await Task.Delay(interval,cancel.Token);if(Stopwatch.GetElapsedTime(Interlocked.Read(ref activity))>=owner.idleTimeout)throw new IOException("UDP association idle");}
        }
    }
}
