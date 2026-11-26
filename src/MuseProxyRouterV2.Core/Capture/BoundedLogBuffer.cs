namespace MuseProxyRouterV2.Core.Capture;

public sealed class BoundedLogBuffer<T>(int capacity)
{
    private readonly Queue<T> items = new();
    private readonly object gate = new();
    public int Count { get { lock (gate) return items.Count; } }
    public void Add(T item)
    {
        lock (gate) { if (items.Count >= capacity) items.Dequeue(); items.Enqueue(item); }
    }
    public T[] Snapshot() { lock (gate) return items.ToArray(); }
    public T[] Drain() { lock (gate) { var result = items.ToArray(); items.Clear(); return result; } }
}

