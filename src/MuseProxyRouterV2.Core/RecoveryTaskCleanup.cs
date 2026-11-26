namespace MuseProxyRouterV2.Core;
public static class RecoveryTaskCleanup
{
    public static void RemoveCompletedSimulation(string name,string runId,string request,string receipt)
        =>Remove(name,runId,request,receipt,"MuseV2-GuardSimulation-");
    public static void RemoveCompletedOwned(string name,string runId,string request,string receipt)
        =>Remove(name,runId,request,receipt,"MuseV2-GuardLive-");
    private static void Remove(string name,string runId,string request,string receipt,string prefix)
    {
        if(!OperatingSystem.IsWindows()||name!=prefix+runId)throw new InvalidDataException("任务归属不明。");
        dynamic service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;service.Connect();dynamic folder=service.GetFolder("\\");
        try
        {
            dynamic task=folder.GetTask(name);dynamic action=task.Definition.Actions.Item(1);
            if(!string.Equals((string)action.Path,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase)||
                !((string)action.Arguments).Contains("\""+request+"\"",StringComparison.Ordinal)||!((string)action.Arguments).Contains("\""+receipt+"\"",StringComparison.Ordinal))
                throw new InvalidDataException("任务执行身份漂移，未删除。");
            folder.DeleteTask(name,0);
        }
        catch(System.Runtime.InteropServices.COMException error)when(error.HResult==unchecked((int)0x80070002)){}
    }
}
