using System.Diagnostics.Eventing.Reader;
using NetworkSentinel.Models;
using NetworkSentinel.Services;
using Xunit;

namespace NetworkSentinel.Tests;

/// <summary>
/// A successful remote logon clears its address's failures against its own account, and
/// is remembered so auto-block leaves the operator's own address alone. Only a logon that
/// proves someone authenticated from that address counts.
/// </summary>
public class RemoteLogonCountingTests
{
    private const string Ip = "203.0.113.7";
    private static readonly DateTime T0 = new(2026, 1, 1, 12, 0, 0);

    private static string SecurityEvent(int id, string ip, string logonType = "10",
                                        string sid = "S-1-5-21-1111-2222-3333-1001", string user = "alice",
                                        string provider = "Microsoft-Windows-Security-Auditing") =>
        $"""
         <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
           <System>
             <Provider Name="{provider}" />
             <EventID>{id}</EventID>
           </System>
           <EventData>
             <Data Name="TargetUserSid">{sid}</Data>
             <Data Name="TargetUserName">{user}</Data>
             <Data Name="LogonType">{logonType}</Data>
             <Data Name="IpAddress">{ip}</Data>
           </EventData>
         </Event>
         """;

    private static void Fail(AuthLogMonitor monitor, int times, ref DateTime now, string user = "alice")
    {
        for (var i = 0; i < times; i++)
        {
            monitor.ProcessRecord(SecurityEvent(4625, Ip, logonType: "3", sid: "S-1-0-0", user: user), 4625, now);
            now = now.AddSeconds(5);
        }
    }

    [Fact]
    public void FourFailuresStillRaiseHigh()
    {
        var monitor = new AuthLogMonitor();
        var now = T0;
        Fail(monitor, 4, ref now);

        var threat = Assert.Single(monitor.DrainPending());
        Assert.Equal(ThreatLevel.High, threat.Level);
        Assert.Equal("4 failed logons in 10 min", threat.Title);
    }

    [Fact]
    public void ALogonClearsTheCountOfItsOwnAccount()
    {
        var monitor = new AuthLogMonitor();
        var now = T0;
        Fail(monitor, 3, ref now);
        monitor.ProcessRecord(SecurityEvent(4624, Ip), 4624, now);
        Fail(monitor, 1, ref now);

        Assert.Empty(monitor.DrainPending());
    }

    [Fact]
    public void ALogonClearsItsAccountHoweverItWasTyped()
    {
        // 4625 records the name as typed; 4624 records the account's own name.
        var monitor = new AuthLogMonitor();
        var now = T0;
        Fail(monitor, 1, ref now, "ALICE");
        Fail(monitor, 1, ref now, @"WORKGROUP\alice");
        Fail(monitor, 1, ref now, "alice@contoso.com");
        monitor.ProcessRecord(SecurityEvent(4624, Ip, user: "Alice"), 4624, now);
        Fail(monitor, 1, ref now);

        Assert.Empty(monitor.DrainPending());
    }

    [Fact]
    public void ALogonClearsOnlyThatAccountsFailures()
    {
        // Someone with a logon here, guessing Administrator's password from the same
        // address: their own logon used to wipe the count, so they could reset it as often
        // as they liked.
        var monitor = new AuthLogMonitor();
        var now = T0;
        Fail(monitor, 3, ref now, "Administrator");
        monitor.ProcessRecord(SecurityEvent(4624, Ip, user: "alice"), 4624, now);
        Fail(monitor, 1, ref now, "Administrator");

        var threat = Assert.Single(monitor.DrainPending());
        Assert.Equal("4 failed logons in 10 min", threat.Title);
        Assert.Equal(new[] { "Administrator" }, threat.AccountsTried);
    }

    [Fact]
    public void ABurstNamesTheAccountsItTriedInItsWindow()
    {
        var monitor = new AuthLogMonitor();
        var now = T0;
        Fail(monitor, 1, ref now, "bob");
        now = now.AddMinutes(11); // bob's attempt has left the window
        Fail(monitor, 2, ref now);
        Fail(monitor, 1, ref now, "Alice"); // the same account, typed differently
        Fail(monitor, 1, ref now, "-");     // an event that named none

        var threat = Assert.Single(monitor.DrainPending());
        Assert.Equal(new[] { "alice", "" }, threat.AccountsTried);
        Assert.EndsWith("Accounts tried: alice.", threat.Detail);
    }

    [Fact]
    public void OnlyAuthenticatedRemoteLogonsAreReported()
    {
        var seen = new List<(string, string)>();
        var monitor = new AuthLogMonitor { SuccessfulLogin = (ip, account) => seen.Add((ip, account)) };

        monitor.ProcessRecord(SecurityEvent(4624, "203.0.113.10", logonType: "10"), 4624, T0); // Remote Desktop
        monitor.ProcessRecord(SecurityEvent(4624, "203.0.113.11", logonType: "3", user: "bob"), 4624, T0);  // SMB / WinRM / NLA
        monitor.ProcessRecord(SecurityEvent(4624, "::ffff:203.0.113.12", logonType: "7"), 4624, T0); // RDP reconnect unlock

        // A null session: anyone can make one, from anywhere.
        monitor.ProcessRecord(SecurityEvent(4624, "198.51.100.1", logonType: "3", sid: "S-1-5-7", user: "ANONYMOUS LOGON"), 4624, T0);
        // An enabled Guest account takes any password.
        monitor.ProcessRecord(SecurityEvent(4624, "198.51.100.2", logonType: "3", sid: "S-1-5-21-1111-2222-3333-501", user: "Guest"), 4624, T0);
        // A service or local logon is not someone arriving over the network.
        monitor.ProcessRecord(SecurityEvent(4624, "198.51.100.3", logonType: "5"), 4624, T0);
        // Not written by LSA.
        monitor.ProcessRecord(SecurityEvent(4624, "198.51.100.4", provider: "SomethingElse"), 4624, T0);
        // No client address to shield.
        monitor.ProcessRecord(SecurityEvent(4624, "-"), 4624, T0);
        monitor.ProcessRecord(SecurityEvent(4624, "127.0.0.1"), 4624, T0);

        Assert.Equal(new[] { ("203.0.113.10", "alice"), ("203.0.113.11", "bob"), ("203.0.113.12", "alice") }, seen);
    }

    [Fact]
    public void AFailedLogonIsNotReportedAsASuccess()
    {
        var seen = new List<string>();
        var monitor = new AuthLogMonitor { SuccessfulLogin = (ip, _) => seen.Add(ip) };
        monitor.ProcessRecord(SecurityEvent(4625, Ip), 4625, T0);
        Assert.Empty(seen);
        // Read back from the log by its own query, so it checks the event ID itself.
        Assert.False(AuthLogMonitor.TryReadSuccessfulLogon(SecurityEvent(4625, Ip), out _, out _));
        Assert.True(AuthLogMonitor.TryReadSuccessfulLogon(SecurityEvent(4624, Ip), out var ip, out var account));
        Assert.Equal((Ip, "alice"), (ip, account));
    }

    [Fact]
    public void TheSecurityLogQueriesParse()
    {
        // Run against a log every account can read: an XPath the event log service rejects
        // throws here, where on the Security channel it would only fail at run time, as
        // Administrator, with the subscription quietly seeing nothing.
        foreach (var xpath in new[] { AuthLogMonitor.SecurityQuery, AuthLogMonitor.EarlierLogonsQuery })
        {
            using var reader = new EventLogReader(new EventLogQuery("Application", PathType.LogName, xpath));
            reader.ReadEvent()?.Dispose();
        }
        Assert.Contains("timediff(@SystemTime) <= 2592000000", AuthLogMonitor.EarlierLogonsQuery);
    }
}

public class RemoteLogonShieldTests
{
    private static string TempPath() =>
        Path.Combine(Path.GetTempPath(), "ns-logons-" + Guid.NewGuid().ToString("N") + ".json");

    [Fact]
    public void AccountsCompareByNameInAnySpelling()
    {
        Assert.Equal("alice", RemoteLogonShield.AccountKey(@"CONTOSO\alice"));
        Assert.Equal("alice", RemoteLogonShield.AccountKey("alice@contoso.com"));
        Assert.Equal("John Smith", RemoteLogonShield.AccountKey(" John Smith "));
        Assert.Equal("", RemoteLogonShield.AccountKey("-"));
        Assert.Equal("", RemoteLogonShield.AccountKey(null));
    }

    [Fact]
    public void ALogonShieldsItsAddressForItsOwnAccount()
    {
        var store = TempPath();
        try
        {
            var shield = new RemoteLogonShield(store);
            shield.RecordLogin("203.0.113.7", "Alice");
            Assert.True(shield.IsShielded("203.0.113.7"));
            Assert.True(shield.IsShielded("::ffff:203.0.113.7"));
            Assert.False(shield.IsShielded("203.0.113.8"));

            // A failed-logon burst is held back only if every account it tried logged on here.
            Assert.True(shield.IsShielded("203.0.113.7", new[] { "alice" }));
            Assert.True(shield.IsShielded("203.0.113.7", new[] { "ALICE", @"WORKGROUP\alice", "alice@contoso.com" }));
            Assert.False(shield.IsShielded("203.0.113.7", new[] { "Administrator" }));
            Assert.False(shield.IsShielded("203.0.113.7", new[] { "alice", "Administrator" }));
            Assert.False(shield.IsShielded("203.0.113.7", new[] { "alice", "" })); // an unnamed attempt
            Assert.False(shield.IsShielded("203.0.113.7", Array.Empty<string>()));
        }
        finally
        {
            File.Delete(store);
        }
    }

    [Fact]
    public void RecentLogonsAreRememberedAcrossRestartsAndThenForgotten()
    {
        var store = TempPath();
        try
        {
            // Near the real clock: loading prunes with it, before a test clock can be set.
            var now = DateTime.UtcNow;
            var shield = new RemoteLogonShield(store) { UtcNow = () => now };
            shield.RecordLogin("203.0.113.7", "alice");
            shield.RecordLogin("192.168.1.20", "alice"); // private: never auto-blocked anyway, not stored
            shield.RecordLogin("203.0.113.9", "-");      // no account: vouches for nothing

            var restarted = new RemoteLogonShield(store) { UtcNow = () => now.AddDays(29) };
            Assert.True(restarted.IsShielded("203.0.113.7"));
            Assert.True(restarted.IsShielded("203.0.113.7", new[] { "alice" }));
            Assert.False(restarted.IsShielded("203.0.113.7", new[] { "Administrator" }));
            Assert.False(restarted.IsShielded("203.0.113.9"));
            Assert.DoesNotContain("192.168.1.20", File.ReadAllText(store));

            restarted.UtcNow = () => now.AddDays(31);
            Assert.False(restarted.IsShielded("203.0.113.7"));
        }
        finally
        {
            File.Delete(store);
        }
    }

    [Fact]
    public void LogonsReadBackFromTheLogKeepTheirOwnTime()
    {
        var store = TempPath();
        try
        {
            var now = DateTime.UtcNow;
            var shield = new RemoteLogonShield(store) { UtcNow = () => now };
            shield.RecordLogins(new[]
            {
                ("203.0.113.7", "alice", now.AddDays(-20)),
                ("203.0.113.7", "alice", now.AddDays(-25)), // older than one already read: ignored
                ("203.0.113.8", "bob", now.AddDays(-31)),   // past remembering already
            });

            Assert.True(shield.IsShielded("203.0.113.7", new[] { "alice" }));
            Assert.False(shield.IsShielded("203.0.113.8"));
            Assert.DoesNotContain("203.0.113.8", File.ReadAllText(store));

            // Twenty days old when read, so ten more days, not thirty.
            shield.UtcNow = () => now.AddDays(11);
            Assert.False(shield.IsShielded("203.0.113.7"));
        }
        finally
        {
            File.Delete(store);
        }
    }

    [Fact]
    public void AFileFromBeforeAccountsWereRecordedIsDropped()
    {
        var store = TempPath();
        File.WriteAllText(store, $"{{\"203.0.113.7\":\"{DateTime.UtcNow:O}\"}}");
        try
        {
            var shield = new RemoteLogonShield(store);
            Assert.False(shield.IsShielded("203.0.113.7"));

            // And the next save replaces it rather than failing on it.
            shield.RecordLogin("203.0.113.8", "alice");
            Assert.True(new RemoteLogonShield(store).IsShielded("203.0.113.8", new[] { "alice" }));
        }
        finally
        {
            File.Delete(store);
        }
    }

    [Fact]
    public void TwoProcessesSharingTheFileKeepEachOthersLogons()
    {
        // The desktop app and the web service each hold a shield over the same file.
        var store = TempPath();
        try
        {
            var desktop = new RemoteLogonShield(store);
            var service = new RemoteLogonShield(store);
            desktop.RecordLogin("203.0.113.7", "alice");
            service.RecordLogin("203.0.113.8", "bob");
            service.RecordLogin("203.0.113.7", "carol");

            var restarted = new RemoteLogonShield(store);
            Assert.True(restarted.IsShielded("203.0.113.7", new[] { "alice", "carol" }));
            Assert.True(restarted.IsShielded("203.0.113.8", new[] { "bob" }));
        }
        finally
        {
            File.Delete(store);
        }
    }

    private static PreventionService DryRunPrevention(RemoteLogonShield shield) =>
        new(new FirewallService(), new AllowlistService(), new AppSettings())
        {
            Enabled = true,
            // Dry run: every gate runs, but no test may write a real firewall rule.
            DryRun = true,
            IsRemoteLogonAddress = shield.IsShielded
        };

    private static ThreatEvent Burst(string ip, params string[] accounts) => new()
    {
        SourceIp = ip, Level = ThreatLevel.High, Type = ThreatType.FailedLogonBurst,
        Title = "4 failed logons in 10 min", AccountsTried = accounts
    };

    [Fact]
    public void AutoBlockHoldsBackARemoteLogonAddressAndSaysWhy()
    {
        var store = TempPath();
        try
        {
            var shield = new RemoteLogonShield(store);
            shield.RecordLogin("203.0.113.7", "alice");
            var prevention = DryRunPrevention(shield);

            var threats = new[] { Burst("203.0.113.7", "alice"), Burst("203.0.113.8", "alice") };
            var result = prevention.Apply(threats);

            var held = Assert.Single(result.Decisions, d => d.Action == PreventionAction.Skipped);
            Assert.Equal("203.0.113.7", held.Ip);
            Assert.Contains("logged on to this machine from it", held.Message);
            Assert.Contains("as every account these attempts tried", held.Message);
            Assert.Contains(result.Decisions, d => d.Ip == "203.0.113.8" && d.Action == PreventionAction.Simulated);
            Assert.Contains("logs on to this machine remotely", prevention.DescribeEnforcement(threats[0])!.Text);
        }
        finally
        {
            File.Delete(store);
        }
    }

    [Fact]
    public void AnOperatorsAddressGuessingAnotherAccountIsStillBlocked()
    {
        // A logon as alice does not excuse guesses at Administrator from the same address —
        // that is anyone with an account here trying to become an administrator, not the
        // operator's typos.
        var store = TempPath();
        try
        {
            var shield = new RemoteLogonShield(store);
            shield.RecordLogin("203.0.113.7", "alice");
            var prevention = DryRunPrevention(shield);

            var guessing = Burst("203.0.113.7", "alice", "Administrator");
            var result = prevention.Apply(new[] { guessing });
            Assert.Contains(result.Decisions, d => d.Ip == "203.0.113.7" && d.Action == PreventionAction.Simulated);
            Assert.DoesNotContain("remotely", prevention.DescribeEnforcement(guessing)!.Text);

            // Any other kind of threat from the operator's address is still held back.
            var scan = new ThreatEvent
            {
                SourceIp = "203.0.113.7", Level = ThreatLevel.High, Type = ThreatType.PortScan, Title = "Port scan"
            };
            Assert.Contains("logs on to this machine remotely", prevention.DescribeEnforcement(scan)!.Text);
        }
        finally
        {
            File.Delete(store);
        }
    }
}
