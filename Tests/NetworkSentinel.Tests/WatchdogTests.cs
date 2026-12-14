using NetworkSentinel.Services;
using Xunit;

namespace NetworkSentinel.Tests;

// Watchdog is process-wide static state, so these must not interleave.
[Collection("Watchdog")]
public class WatchdogTests
{
    private static (List<string> lines, IDisposable restore) Capture()
    {
        var lines = new List<string>();
        var oldSink = Watchdog.Sink;
        var oldStall = Watchdog.StallAfter;
        Watchdog.Sink = l => { lock (lines) lines.Add(l); };
        Watchdog.StallAfter = TimeSpan.FromMilliseconds(50);
        return (lines, new Restore(() => { Watchdog.Sink = oldSink; Watchdog.StallAfter = oldStall; }));
    }

    private sealed class Restore(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }

    [Fact]
    public void A_pass_that_runs_too_long_is_named_once_and_its_recovery_is_reported()
    {
        var (lines, restore) = Capture();
        using (restore)
        {
            var name = "stuck-" + Guid.NewGuid().ToString("N");
            var scope = Watchdog.Work(name);
            Thread.Sleep(120);
            Watchdog.CheckOnce();
            Watchdog.CheckOnce(); // inside the reminder window: must not repeat

            lock (lines) Assert.Single(lines, l => l.Contains(name) && l.Contains("stuck"));

            scope.Dispose();
            lock (lines) Assert.Contains(lines, l => l.Contains(name) && l.Contains("moving again"));
        }
    }

    [Fact]
    public void A_quick_pass_and_idle_time_between_passes_are_never_reported()
    {
        var (lines, restore) = Capture();
        using (restore)
        {
            var name = "quick-" + Guid.NewGuid().ToString("N");
            using (Watchdog.Work(name)) { }
            Thread.Sleep(120); // idle longer than StallAfter
            Watchdog.CheckOnce();

            lock (lines) Assert.DoesNotContain(lines, l => l.Contains(name));
        }
    }
}
