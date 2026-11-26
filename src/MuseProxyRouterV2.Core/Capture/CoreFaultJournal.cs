using System.Text;
using System.Text.Json;

namespace MuseProxyRouterV2.Core.Capture;

// Core evidence has its own bounded retention, so connection churn cannot
// immediately rotate away the event needed to diagnose a stopped worker.
internal sealed class CoreFaultJournal(DiagnosticOptions options, string sessionId) : IAsyncDisposable
{
    private StreamWriter? file;
    private long size;
    private int serial;
    private DateTime nextPrune = DateTime.MinValue;
    public async Task WriteAsync(DiagnosticEvent entry)
    {
        var line = JsonSerializer.Serialize(entry); var bytes = Encoding.UTF8.GetByteCount(line) + 1;
        if (bytes > options.MaxFileBytes) throw new IOException("Core metadata exceeds journal bound");
        try {
            if (file is null || size + bytes > options.MaxFileBytes || DateTime.UtcNow >= nextPrune) {
                if (file is not null) { await file.DisposeAsync(); file = null; }
                var directory = Path.Combine(options.Directory, "CoreFaults"); Directory.CreateDirectory(directory);
                var existing = Directory.GetFiles(directory, "core-*.jsonl").Select(p => new FileInfo(p)).OrderBy(f => f.LastWriteTimeUtc).ToList();
                foreach (var old in existing.Where(f => f.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-options.RetentionDays)).ToArray()) { old.Delete(); existing.Remove(old); }
                while (existing.Count >= Math.Min(4, options.MaxFiles)) { existing[0].Delete(); existing.RemoveAt(0); }
                var path = Path.Combine(directory, $"core-{DateTime.UtcNow:yyyyMMdd-HHmmssfff}-{sessionId}-{serial++}.jsonl");
                file = new(new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read | FileShare.Delete), new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
                size = 0; nextPrune = DateTime.UtcNow.AddHours(1);
            }
            await file.WriteLineAsync(line); size += bytes;
        } catch { if (file is not null) { try { await file.DisposeAsync(); } catch { } file = null; } throw; }
    }
    public async ValueTask DisposeAsync() { if (file is not null) await file.DisposeAsync(); }
}

