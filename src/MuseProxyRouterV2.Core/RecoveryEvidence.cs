using System.Text.Json;

namespace MuseProxyRouterV2.Core;
public sealed class RecoveryEvidence(string path)
{
    private readonly object sync=new();
    public string RunId {get;}=Guid.NewGuid().ToString("N");
    public bool WriteFailed {get;private set;}
    public void Record(string component,string phase,string state,Exception? error=null,int? pid=null,int? exitCode=null)
    {
        try
        {
            lock(sync)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                if(File.Exists(path)&&new FileInfo(path).Length>=256*1024)
                {File.Move(path,path+".1",true);}
                // No exception Message, raw stderr, configuration, endpoints or credentials.
                File.AppendAllText(path,JsonSerializer.Serialize(new{Time=DateTimeOffset.UtcNow,RunId,Component=component,Phase=phase,State=state,ErrorType=error?.GetType().Name,Code=error?.HResult,Pid=pid,ExitCode=exitCode})+Environment.NewLine);
            }
        }
        catch{WriteFailed=true;}
    }
}
