using System.Collections.Concurrent;
using System.Diagnostics;

namespace NetworkSentinel.Services;

/// <summary>
/// Says out loud when a background loop stops making progress. A monitor that wedges
/// inside a sample (a lock that is never released, a child process that outlives its
/// timeout, a blocked read) leaves no trace: the process stays up, systemd sees nothing
/// wrong, and the only symptom is that events quietly stop. This writes the name of the
/// stuck loop to stderr — the journal, under the service — while it is still stuck.
///
/// Loops wrap one pass in <c>using (Watchdog.Work("name")) { … }</c>. Idle time between
/// passes is never counted, so no loop needs to know its own interval. The checking
/// thread is a dedicated one, not a pool thread, so it still runs when the pool is
/// starved — which it also reports, because a starved pool freezes every loop at once
/// without any single one being "inside" a pass.
/// </summary>
public static class Watchdog
{
    /// <summary>How long one pass may run before it is called stuck.</summary>
    internal static TimeSpan StallAfter { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>How long a queued pool work item may wait before the pool is called starved.</summary>
    internal static TimeSpan PoolLagAfter { get; set; } = TimeSpan.FromSeconds(15);

    internal static TimeSpan CheckEvery { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>A loop that stays stuck is mentioned again this often, not every check.</summary>
    private static readonly TimeSpan Reminder = TimeSpan.FromMinutes(5);

    internal sealed class Entry
    {
        public long StartedAt;       // Stopwatch timestamp of the pass in progress; 0 = idle.
        public long LastReportedAt;  // 0 = not reported for this pass.
    }

    private static readonly ConcurrentDictionary<string, Entry> Loops = new();
    private static readonly object StartGate = new();
    private static Thread? _thread;

    private static long _probeQueuedAt;  // 0 = no probe in flight.
    private static volatile bool _poolReported;

    /// <summary>Every report goes through here so tests can capture it.</summary>
    internal static Action<string> Sink { get; set; } = line => Console.Error.WriteLine(line);

    public readonly struct Scope : IDisposable
    {
        private readonly string _name;
        private readonly Entry _entry;

        internal Scope(string name, Entry entry)
        {
            _name = name;
            _entry = entry;
        }

        public void Dispose()
        {
            var started = Interlocked.Exchange(ref _entry.StartedAt, 0);
            if (started != 0 && Interlocked.Exchange(ref _entry.LastReportedAt, 0) != 0)
                Report($"Watchdog: {_name} is moving again after {Seconds(Stopwatch.GetTimestamp() - started)}s.");
        }
    }

    /// <summary>Marks the start of one pass of the named loop; dispose when the pass ends.</summary>
    public static Scope Work(string name)
    {
        EnsureStarted();
        var entry = Loops.GetOrAdd(name, _ => new Entry());
        Interlocked.Exchange(ref entry.LastReportedAt, 0);
        Interlocked.Exchange(ref entry.StartedAt, Stopwatch.GetTimestamp());
        return new Scope(name, entry);
    }

    private static void EnsureStarted()
    {
        if (_thread != null) return;
        lock (StartGate)
        {
            if (_thread != null) return;
            _thread = new Thread(Run) { IsBackground = true, Name = "Watchdog" };
            _thread.Start();
        }
    }

    private static void Run()
    {
        while (true)
        {
            Thread.Sleep(CheckEvery);
            try { CheckOnce(); }
            catch { /* the watchdog must never be the thing that fails */ }
        }
    }

    /// <summary>One inspection; internal so tests can drive it without waiting.</summary>
    internal static void CheckOnce()
    {
        var now = Stopwatch.GetTimestamp();

        foreach (var (name, entry) in Loops)
        {
            var started = Interlocked.Read(ref entry.StartedAt);
            if (started == 0) continue;

            var running = TimeSpan.FromSeconds((now - started) / (double)Stopwatch.Frequency);
            if (running < StallAfter) continue;

            var last = Interlocked.Read(ref entry.LastReportedAt);
            if (last != 0 && TimeSpan.FromSeconds((now - last) / (double)Stopwatch.Frequency) < Reminder)
                continue;

            Interlocked.Exchange(ref entry.LastReportedAt, now);
            Report($"Watchdog: {name} has been inside one pass for {(int)running.TotalSeconds}s — "
                 + "it is stuck, and everything that depends on it has stopped updating. "
                 + $"({PoolSummary()})");
        }

        // Pool canary: queue an item, and see whether it ever runs.
        var queued = Interlocked.Read(ref _probeQueuedAt);
        if (queued == 0)
        {
            Interlocked.Exchange(ref _probeQueuedAt, now);
            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                Interlocked.Exchange(ref _probeQueuedAt, 0);
                if (_poolReported)
                {
                    _poolReported = false;
                    Report("Watchdog: the thread pool is serving work again.");
                }
            }, null);
        }
        else if (!_poolReported
                 && TimeSpan.FromSeconds((now - queued) / (double)Stopwatch.Frequency) >= PoolLagAfter)
        {
            _poolReported = true;
            Report($"Watchdog: a queued work item has not started for {Seconds(now - queued)}s — "
                 + $"the thread pool is starved, so every loop and web request is frozen. ({PoolSummary()})");
        }
    }

    private static string PoolSummary()
        => $"pool threads={ThreadPool.ThreadCount}, queued={ThreadPool.PendingWorkItemCount}, "
         + $"managed memory={GC.GetTotalMemory(false) / (1024 * 1024)} MB";

    private static int Seconds(long ticks) => (int)(ticks / (double)Stopwatch.Frequency);

    private static void Report(string line)
    {
        try { Sink(line); }
        catch { /* stderr closed — nothing sensible left to do */ }
    }
}
