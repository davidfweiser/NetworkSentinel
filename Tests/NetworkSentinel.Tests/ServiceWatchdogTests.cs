using System.Net.Sockets;
using System.Text;
using NetworkSentinel.Services;
using Xunit;

namespace NetworkSentinel.Tests;

/// <summary>
/// The systemd watchdog: pings go out only while the service is healthy, so a hung console
/// is restarted instead of sitting "active (running)" and answering nothing.
/// </summary>
public class ServiceWatchdogTests
{
    private sealed class Recorder
    {
        public List<string> Sent { get; } = new();
        public List<string> Logged { get; } = new();
        public bool Send(string state) { lock (Sent) Sent.Add(state); return true; }
        public void Log(string line) { lock (Logged) Logged.Add(line); }
        public int Pings { get { lock (Sent) return Sent.Count(s => s == "WATCHDOG=1"); } }
    }

    private static ServiceWatchdog Watchdog(Recorder r, Func<string?> check, int timeoutSeconds = 60) =>
        new(r.Send, TimeSpan.FromSeconds(timeoutSeconds), check, r.Log);

    [Fact]
    public void PingsWhileHealthy()
    {
        var r = new Recorder();
        var dog = Watchdog(r, () => null);

        dog.Beat();
        dog.Beat();

        Assert.Equal(new[] { "WATCHDOG=1", "WATCHDOG=1" }, r.Sent);
        Assert.Empty(r.Logged);
    }

    [Fact]
    public void WithholdsThePingWhileUnhealthy_AndSaysWhyOnce()
    {
        var r = new Recorder();
        var dog = Watchdog(r, () => "the monitor's poll loop has not finished a cycle in over 120 s");

        dog.Beat();
        dog.Beat();
        dog.Beat();

        Assert.Equal(0, r.Pings);
        // One status line and one journal line for a problem that lasts, not one per check.
        var status = Assert.Single(r.Sent);
        Assert.StartsWith("STATUS=Not answering: the monitor's poll loop", status);
        var logged = Assert.Single(r.Logged);
        Assert.Contains("not pinging systemd", logged);
    }

    [Fact]
    public void ResumesPingingWhenHealthAgain()
    {
        var r = new Recorder();
        string? problem = "the monitor's lock has been held for over 10 s";
        var dog = Watchdog(r, () => problem);

        dog.Beat();
        problem = null;
        dog.Beat();

        Assert.Equal(1, r.Pings);
        Assert.Contains("STATUS=", r.Sent); // clears the "Not answering" status line
        Assert.Contains(r.Logged, l => l.Contains("healthy again"));
    }

    [Fact]
    public void AHealthCheckThatThrowsCountsAsUnhealthy()
    {
        var r = new Recorder();
        var dog = Watchdog(r, () => throw new InvalidOperationException("boom"));

        dog.Beat();

        Assert.Equal(0, r.Pings);
        Assert.Contains(r.Logged, l => l.Contains("boom"));
    }

    [Theory]
    [InlineData(60, 20)]
    [InlineData(30, 10)]
    [InlineData(1, 1)] // never more often than once a second
    public void PingsThreeTimesPerTimeout(int timeoutSeconds, int expectedIntervalSeconds)
    {
        var dog = Watchdog(new Recorder(), () => null, timeoutSeconds);
        Assert.Equal(TimeSpan.FromSeconds(expectedIntervalSeconds), dog.Interval);
    }

    [Fact]
    public async Task TheLoopPingsSystemdOverARealNotifySocket()
    {
        using var listener = BindDatagramSocket(out var path);
        using var notifier = new SystemdNotifier(path);
        using var dog = new ServiceWatchdog(notifier.Send, TimeSpan.FromSeconds(3), () => null, _ => { });

        dog.Start();

        Assert.Equal("WATCHDOG=1", await ReceiveAsync(listener));
        Assert.Equal("WATCHDOG=1", await ReceiveAsync(listener)); // and again, one interval later
    }

    // ── SystemdNotifier ───────────────────────────────────────────────────────

    [Fact]
    public async Task NotifierSendsToAFileSystemSocket()
    {
        using var listener = BindDatagramSocket(out var path);
        using var notifier = new SystemdNotifier(path);

        Assert.True(notifier.Send("WATCHDOG=1"));
        Assert.Equal("WATCHDOG=1", await ReceiveAsync(listener));
    }

    [Fact]
    public async Task NotifierSendsToAnAbstractSocket()
    {
        if (!OperatingSystem.IsLinux()) return; // the abstract namespace is Linux-only

        // systemd writes an abstract address with a leading '@'; the kernel's spelling is a NUL.
        var name = "networksentinel-test-" + Guid.NewGuid().ToString("N");
        using var listener = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint("\0" + name));
        using var notifier = new SystemdNotifier("@" + name);

        Assert.True(notifier.Send("WATCHDOG=1"));
        Assert.Equal("WATCHDOG=1", await ReceiveAsync(listener));
    }

    [Fact]
    public void NotifierReportsASendWithNobodyListening()
    {
        var path = Path.Combine(Path.GetTempPath(), "ns-notify-" + Guid.NewGuid().ToString("N"));
        using var notifier = new SystemdNotifier(path);

        Assert.False(notifier.Send("WATCHDOG=1"));
    }

    [Theory]
    [InlineData("60000000", null, 60)]
    [InlineData("60000000", "", 60)]
    [InlineData("60000000", "4242", 60)] // the watched process is this one
    [InlineData("30000000", "4242", 30)]
    public void WatchdogTimeoutIsReadFromSystemd(string usec, string? pid, int expectedSeconds)
    {
        Assert.Equal(TimeSpan.FromSeconds(expectedSeconds),
            SystemdNotifier.ParseWatchdogTimeout(usec, pid, ownPid: 4242));
    }

    [Theory]
    [InlineData(null, null)]          // no watchdog configured
    [InlineData("", null)]
    [InlineData("0", null)]
    [InlineData("-5", null)]
    [InlineData("sixty", null)]
    [InlineData("60000000", "1234")]  // inherited from the process systemd is really watching
    [InlineData("60000000", "abc")]
    [InlineData("99999999999999999999", null)]
    public void NoWatchdogWhenSystemdIsNotWatchingThisProcess(string? usec, string? pid)
    {
        Assert.Null(SystemdNotifier.ParseWatchdogTimeout(usec, pid, ownPid: 4242));
    }

    // ── The monitor's health check ───────────────────────────────────────────

    [Fact]
    public void AStalledPollLoopIsReported()
    {
        var twoMinutes = TimeSpan.FromMinutes(2);

        Assert.Null(NetworkMonitorService.StallReason(running: true, lastCycleTicks: 1_000, nowTicks: 1_000 + 5_000, twoMinutes));
        Assert.Null(NetworkMonitorService.StallReason(running: true, lastCycleTicks: 1_000, nowTicks: 1_000 + 120_000, twoMinutes));

        var stalled = NetworkMonitorService.StallReason(running: true, lastCycleTicks: 1_000, nowTicks: 1_000 + 120_001, twoMinutes);
        Assert.Equal("the monitor's poll loop has not finished a cycle in over 120 s", stalled);

        // The same words however long it lasts, so the watchdog reports it once.
        Assert.Equal(stalled,
            NetworkMonitorService.StallReason(running: true, lastCycleTicks: 1_000, nowTicks: 1_000 + 900_000, twoMinutes));
    }

    [Fact]
    public void PausedMonitoringIsNotAStall()
    {
        Assert.Null(NetworkMonitorService.StallReason(running: false, lastCycleTicks: 0, nowTicks: 10_000_000, TimeSpan.FromMinutes(2)));
    }

    [Fact]
    public async Task AMonitorLockHeldTooLongIsReported()
    {
        using var monitor = new NetworkMonitorService();
        Assert.Null(monitor.DescribeStall(TimeSpan.FromMinutes(2), TimeSpan.FromMilliseconds(200)));

        // What the console looked like in the DNS/allowlist deadlock: something sat on the
        // lock every request needs, and never let go.
        using var holding = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var holder = Task.Factory.StartNew(() =>
        {
            lock (monitor.SyncRootForTests)
            {
                holding.Set();
                release.Wait(TimeSpan.FromSeconds(30));
            }
        }, TaskCreationOptions.LongRunning);

        Assert.True(holding.Wait(TimeSpan.FromSeconds(10)));
        try
        {
            Assert.Equal("the monitor's lock has been held for over 0 s",
                monitor.DescribeStall(TimeSpan.FromMinutes(2), TimeSpan.FromMilliseconds(200)));
        }
        finally
        {
            release.Set();
            await holder;
        }

        Assert.Null(monitor.DescribeStall(TimeSpan.FromMinutes(2), TimeSpan.FromMilliseconds(200)));
    }

    // ── The shipped units ────────────────────────────────────────────────────

    [Fact]
    public void PackagedUnitTurnsTheWatchdogOn()
    {
        var unit = TestEnv.RepoFile("scripts/systemd/networksentinel-web.service");
        if (unit == null) return;

        AssertWatchdogLines(File.ReadAllText(unit));
    }

    [Fact]
    public void InstallerFallbackUnitTurnsTheWatchdogOn()
    {
        // Written by the installer when the packaged template is missing; it has drifted
        // from the template before.
        var installer = TestEnv.RepoFile("scripts/install-from-package.sh");
        if (installer == null) return;

        AssertWatchdogLines(File.ReadAllText(installer));
    }

    private static void AssertWatchdogLines(string text)
    {
        // Live settings at the start of a line, not only described in a comment.
        text = text.Replace("\r\n", "\n");
        Assert.Contains("\nWatchdogSec=60\n", text);
        Assert.Contains("\nNotifyAccess=main\n", text);
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private static Socket BindDatagramSocket(out string path)
    {
        path = Path.Combine(Path.GetTempPath(), "ns-notify-" + Guid.NewGuid().ToString("N"));
        var socket = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(path));
        return socket;
    }

    private static async Task<string> ReceiveAsync(Socket socket)
    {
        var buffer = new byte[256];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var n = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
        return Encoding.UTF8.GetString(buffer, 0, n);
    }
}
