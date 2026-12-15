using NetworkSentinel.Native;
using NetworkSentinel.Services;
using Xunit;

namespace NetworkSentinel.Tests;

/// <summary>
/// The DNS hygiene monitor asks the allowlist about each plaintext query's resolver, and
/// the allowlist reports each refresh back to the DNS monitor. Both used to make that call
/// while holding their own lock, so they took the same two locks in opposite orders. A DNS
/// query leaving the box during a refresh deadlocked the pair; the poll loop then stuck
/// waiting on the DNS monitor, and the web console stopped answering while the service
/// still showed as running.
///
/// In production the overlap is left to chance: on a VPN server, tunnel clients send a
/// steady stream of such queries, and the freeze came after a few days. The two hooks
/// below hold each thread at its call into the other service, where it used to hold its
/// own lock, until the other thread gets there too. The overlap then happens on every
/// run. The hooks take no lock of their own.
/// </summary>
public class DnsAllowlistDeadlockTests
{
    // Generous, so an allowlist refresh still reaches the overlap on a machine with no
    // working DNS, where each of the built-in domains has to time out first.
    private static readonly TimeSpan HookWait = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan TestWait = TimeSpan.FromSeconds(120);

    [Fact]
    public async Task ADnsQueryDuringAnAllowlistRefreshDoesNotDeadlock()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ns-deadlock-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var db = Path.Combine(dir, "allowlist.json");
        // Windows answers localhost itself, without asking a DNS server, so the refresh
        // always has an answer to report.
        File.WriteAllText(db, """{ "version": 1, "domains": [ "localhost" ] }""");

        var allowlist = new AllowlistService(db) { UseRemoteFeed = false };
        var dns = new DnsHygieneMonitor { ApprovedResolvers = "10.8.0.1" };

        // The production wiring (SentinelCore and NetworkMonitorService).
        dns.IsAddressAllowlisted = allowlist.IsAllowed;

        var dnsAtCrossCall = new ManualResetEventSlim();
        var allowlistAtCrossCall = new ManualResetEventSlim();

        // The DNS monitor, just before it asks the allowlist about the resolver.
        dns.IsVpnClientAddress = _ =>
        {
            dnsAtCrossCall.Set();
            allowlistAtCrossCall.Wait(HookWait);
            return true; // a tunnel client's query, as on a VPN server
        };

        // The allowlist, just before it tells the DNS monitor what a domain resolved to.
        allowlist.ResolutionObserver = (domain, ips) =>
        {
            allowlistAtCrossCall.Set();
            dnsAtCrossCall.Wait(HookWait);
            dns.ObserveAllowlistResolution(domain, ips, DateTime.Now);
        };

        dns.Start();

        var query = new FlowEvent
        {
            Protocol = "udp",
            SourceAddress = "10.8.0.2",
            SourcePort = 41234,
            DestinationAddress = "203.0.113.7", // not allowlisted, so IsAllowed takes its lock
            DestinationPort = 53
        };

        // The ETW consumer is a dedicated thread in production too.
        var flowThread = Task.Factory.StartNew(
            () => dns.ObserveFlow(query, DateTime.Now), TaskCreationOptions.LongRunning);
        var refresh = Task.Run(() => allowlist.RefreshAsync());

        var both = Task.WhenAll(flowThread, refresh);
        var finished = await Task.WhenAny(both, Task.Delay(TestWait)) == both;

        Assert.True(dnsAtCrossCall.IsSet && allowlistAtCrossCall.IsSet,
            "The two threads never reached the overlap, so this run proves nothing.");
        Assert.True(finished,
            "Deadlock: the DNS monitor and the allowlist each hold their own lock while waiting for the other's.");

        await both; // surfaces an exception from either side
        dns.Stop();
        allowlist.Dispose();
        try { Directory.Delete(dir, recursive: true); } catch { /* temp */ }
    }
}
