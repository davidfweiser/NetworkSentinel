namespace NetworkSentinel.Services;

/// <summary>
/// Feeds systemd's watchdog while the service is doing its job, and stops when it is not,
/// so that systemd restarts a service that has hung, not only one that has exited.
///
/// <c>Restart=on-failure</c> alone never fired for the console's worst failure: a deadlock
/// left the process alive, the web console answering nothing, and monitoring stopped,
/// while <c>systemctl status</c> still said "active (running)". With <c>WatchdogSec=</c> in
/// the unit, systemd expects a <c>WATCHDOG=1</c> within that time and kills the service when
/// none arrives; Restart=on-failure then starts it again.
///
/// A ping is sent only after a health check passes, and from a thread-pool timer. A stuck
/// monitor fails the check; a thread pool too starved to run timers cannot send the ping
/// at all, and that starvation is what leaves the console unable to serve requests too.
/// </summary>
public sealed class ServiceWatchdog : IDisposable
{
    private readonly Func<string, bool> _send;
    private readonly Func<string?> _check;
    private readonly Action<string> _log;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private string? _problem;
    private SystemdNotifier? _notifier; // owned when built from the environment

    /// <param name="send">Delivers one sd_notify message.</param>
    /// <param name="timeout">The unit's WatchdogSec.</param>
    /// <param name="check">Null when healthy, otherwise what is wrong.</param>
    /// <param name="log">Where a change of health is reported (the journal, via stderr).</param>
    public ServiceWatchdog(Func<string, bool> send, TimeSpan timeout, Func<string?> check, Action<string> log)
    {
        _send = send;
        _check = check;
        _log = log;
        // sd_watchdog_enabled(3) advises pinging at half the timeout; a third leaves room
        // for one late timer on a busy machine without a restart.
        Interval = TimeSpan.FromTicks(Math.Max(timeout.Ticks / 3, TimeSpan.TicksPerSecond));
    }

    /// <summary>Time between health checks, and so between pings while healthy.</summary>
    public TimeSpan Interval { get; }

    /// <summary>
    /// A watchdog for this process if systemd is watching it (the unit sets WatchdogSec
    /// and passes a notify socket), otherwise null: run by hand, the console has no one
    /// to ping.
    /// </summary>
    public static ServiceWatchdog? FromEnvironment(Func<string?> check, Action<string> log)
    {
        if (SystemdNotifier.WatchdogTimeout() is not { } timeout)
            return null;
        if (SystemdNotifier.FromEnvironment() is not { } notifier)
            return null;

        return new ServiceWatchdog(notifier.Send, timeout, check, log) { _notifier = notifier };
    }

    public void Start()
    {
        if (_loop != null) return;
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _loop = Task.Run(() => RunAsync(ct), ct);
    }

    private async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            Beat();
            try
            {
                await Task.Delay(Interval, ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>One health check, and a ping if it passed. The loop's body, for tests.</summary>
    internal void Beat()
    {
        string? problem;
        try
        {
            problem = _check();
        }
        catch (Exception ex)
        {
            problem = $"the health check itself failed ({ex.Message})";
        }

        if (problem == null)
        {
            _send("WATCHDOG=1");
            if (_problem != null)
            {
                _log("Watchdog: healthy again; pinging systemd.");
                _send("STATUS=");
                _problem = null;
            }
            return;
        }

        // Reported once per distinct problem, not on every check while it lasts.
        if (problem != _problem)
        {
            _log($"Watchdog: not pinging systemd, because {problem}. " +
                 "systemd restarts the service if no ping arrives within WatchdogSec.");
            _send($"STATUS=Not answering: {problem}");
            _problem = problem;
        }
    }

    public void Dispose()
    {
        var cts = Interlocked.Exchange(ref _cts, null);
        if (cts != null)
        {
            cts.Cancel();
            try { _loop?.Wait(2000); } catch { /* shutting down */ }
            cts.Dispose();
        }
        _loop = null;
        _notifier?.Dispose();
    }
}
