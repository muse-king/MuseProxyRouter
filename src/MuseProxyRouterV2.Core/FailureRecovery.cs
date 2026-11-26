namespace MuseProxyRouterV2.Core;
public enum ComponentFault{XrayExited,SingBoxExited,UpstreamUnavailable,ManagerExited,RecoveryWorkerUnavailable}
public sealed record SelfHealResult(string Status,string Action,bool NetworkRestored);
public interface IFailureRecoveryActions
{
    bool IndependentRecoveryReady{get;}
    bool OwnedXrayIdentityConfirmed{get;}
    Task RestartOwnedXray(CancellationToken token);
    Task<bool> ActualProxyHealthy(CancellationToken token);
    Task StopOwnedRouting(CancellationToken token);
    Task<bool> IndependentRollback(CancellationToken token);
    Task<bool> VerifyBaseline(CancellationToken token);
    Task Delay(TimeSpan delay,CancellationToken token);
}
/// <summary>Bounded automatic rescue; no implicit Windows mutation authorization.</summary>
public sealed class FailureRecovery(IFailureRecoveryActions actions,RecoveryEvidence evidence)
{
    private readonly SemaphoreSlim gate=new(1,1);private bool xrayRestartUsed;
    public bool CanEnableRouting=>actions.IndependentRecoveryReady;
    public async Task<SelfHealResult> Handle(ComponentFault fault,CancellationToken token=default)
    {
        await gate.WaitAsync(token);
        try
        {
            evidence.Record("supervisor",fault.ToString(),"Detected");
            if(fault==ComponentFault.RecoveryWorkerUnavailable||!actions.IndependentRecoveryReady)
                return new("BLOCKED","独立恢复未就绪；禁止启用或自动重启分流，保存残留并人工核验",false);
            if(fault==ComponentFault.XrayExited&&!xrayRestartUsed&&actions.OwnedXrayIdentityConfirmed)
            {
                xrayRestartUsed=true;
                try{await actions.RestartOwnedXray(token);if(await actions.ActualProxyHealthy(token))return new("PASS","自有Xray重启一次且实际代理健康通过",false);}
                catch(Exception error){evidence.Record("supervisor","XrayRescue","Failed",error);}
            }
            if(fault==ComponentFault.UpstreamUnavailable)
            {
                for(int attempt=0;attempt<3;attempt++)
                {
                    try{await actions.Delay(TimeSpan.FromSeconds(1<<attempt),token);if(await actions.ActualProxyHealthy(token))return new("PASS","上游在有界退避内恢复；未重启核心",false);}
                    catch(Exception error){evidence.Record("supervisor","UpstreamProbe","Failed",error);}
                }
            }
            // Once rollback starts, cancellation from a dead controller cannot abandon it.
            using var cleanupDeadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try
            {
                await actions.StopOwnedRouting(cleanupDeadline.Token);
                if(!await actions.IndependentRollback(cleanupDeadline.Token)||!await actions.VerifyBaseline(cleanupDeadline.Token))
                    return new("PARTIAL","安全退出后恢复/后置核验失败，保留告警与资源证据",false);
                evidence.Record("supervisor","SafeExit","Verified");return new("PASS","自救未成功；本实例恢复已核验",true);
            }
            catch(Exception error){evidence.Record("supervisor","SafeExit","RecoveryRequired",error);return new("PARTIAL","独立恢复失败，禁止假报成功",false);}
        }
        finally{gate.Release();}
    }
}
