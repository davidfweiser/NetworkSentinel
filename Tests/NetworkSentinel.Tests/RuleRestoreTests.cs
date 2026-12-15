using NetworkSentinel.Models;
using NetworkSentinel.Services;
using Xunit;

namespace NetworkSentinel.Tests;

/// <summary>
/// Rules come back after a reboot or a firewall reload. The kernel forgets every
/// nft/iptables rule; the ledger does not, and the startup pass used to drop the
/// ledger entries instead of writing the rules back — so every block had to be put
/// back by hand after each restart.
/// </summary>
public class RuleRestoreTests
{
    private static readonly FirewallService.FirewallTools AllTools =
        new("/usr/sbin/nft", "/usr/sbin/iptables", "/usr/sbin/ip6tables");

    private static readonly HashSet<string> NftRead = new(StringComparer.OrdinalIgnoreCase) { "nft" };

    private static FirewallRuleInfo IpBlock(string ip, bool inbound, string backend = "nft",
        string description = "Blocked by hand", DateTime? expires = null) => new()
    {
        Name = FirewallService.IpRuleName(ip, inbound),
        Description = description,
        Enabled = true,
        IsBlock = true,
        Direction = inbound ? FirewallDirection.Inbound : FirewallDirection.Outbound,
        RemoteAddresses = ip,
        Protocol = "Any",
        Kind = FirewallRuleKind.IpBlock,
        Backend = backend,
        ExpiresUtc = expires
    };

    private const string RebootedNftTable = "";

    [Fact]
    public void AfterARebootEveryLiveRuleIsPutBack()
    {
        var ledger = new[]
        {
            IpBlock("203.0.113.9", inbound: true),
            IpBlock("203.0.113.9", inbound: false),
            IpBlock("2001:db8::7", inbound: true),
        };

        var plan = FirewallService.PlanRestore(ledger, RebootedNftTable, NftRead, AllTools, guard: null);

        Assert.Equal(ledger.Select(r => r.Name), plan.Restore.Select(r => r.Name));
        Assert.Empty(plan.Drop);
    }

    [Fact]
    public void RulesStillInTheKernelAreLeftAlone()
    {
        var live = IpBlock("203.0.113.9", inbound: true);
        var lost = IpBlock("203.0.113.10", inbound: true);
        var dump = $"ip saddr 203.0.113.9 counter packets 0 bytes 0 drop comment \"{live.Name}\"";

        var plan = FirewallService.PlanRestore(new[] { live, lost }, dump, NftRead, AllTools, guard: null);

        Assert.Equal(new[] { lost.Name }, plan.Restore.Select(r => r.Name));
    }

    [Fact]
    public void ExpiredBlocksAreForgottenNotRestored()
    {
        var expired = IpBlock("203.0.113.9", inbound: true, expires: DateTime.UtcNow.AddMinutes(-1));
        var running = IpBlock("203.0.113.10", inbound: true, expires: DateTime.UtcNow.AddHours(3));

        var plan = FirewallService.PlanRestore(new[] { expired, running }, RebootedNftTable, NftRead, AllTools, null);

        Assert.Equal(new[] { running.Name }, plan.Restore.Select(r => r.Name));
        Assert.Equal(expired.Name, Assert.Single(plan.Drop).Name);
    }

    [Fact]
    public void ABackendThatWasNotReadJudgesNothing()
    {
        // iptables could not be listed (a refused sudo, a timeout): its rules may well be
        // there, and writing them again would stack duplicates.
        var rule = IpBlock("203.0.113.9", inbound: true, backend: "iptables");

        var plan = FirewallService.PlanRestore(new[] { rule }, "", NftRead, AllTools, null);

        Assert.Empty(plan.Restore);
        Assert.Empty(plan.Drop);
    }

    [Fact]
    public void UfwRulesAreLeftToUfw()
    {
        var rule = IpBlock("203.0.113.9", inbound: true, backend: "ufw");
        var consulted = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "nft", "iptables", "ufw" };

        var plan = FirewallService.PlanRestore(new[] { rule }, "", consulted, AllTools, null);

        Assert.Empty(plan.Restore);
        Assert.Empty(plan.Drop);
    }

    [Fact]
    public void TheGuardCanKeepARuleOut()
    {
        var rule = IpBlock("203.0.113.9", inbound: true);

        var plan = FirewallService.PlanRestore(new[] { rule }, RebootedNftTable, NftRead, AllTools,
            _ => "someone logs in from it");

        Assert.Empty(plan.Restore);
        Assert.Equal("someone logs in from it", Assert.Single(plan.Drop).Why);
    }

    [Fact]
    public void ARuleNoToolCanWriteIsForgotten()
    {
        var v6 = IpBlock("2001:db8::7", inbound: true, backend: "iptables");
        var consulted = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "iptables" };
        var noIp6tables = AllTools with { Ip6tables = null };

        var plan = FirewallService.PlanRestore(new[] { v6 }, "", consulted, noIp6tables, null);

        Assert.Empty(plan.Restore);
        Assert.Single(plan.Drop);
    }

    [Theory]
    [InlineData("NetworkSentinel-Rule-SSH", false)]
    [InlineData("NetworkSentinel-Rule-SSH-2", true)]
    public void NestedNamesAreNotMistakenForEachOther(string name, bool present)
    {
        // "…-SSH" is a prefix of "…-SSH-2"; a substring test read a lost SSH rule as live.
        const string nft = "tcp dport 2222 counter packets 0 bytes 0 accept comment \"NetworkSentinel-Rule-SSH-2\"";
        const string ipt = "ACCEPT  tcp  --  0.0.0.0/0  0.0.0.0/0  tcp dpt:2222 /* NetworkSentinel-Rule-SSH-2 */";

        Assert.Equal(present, FirewallService.KernelHasRule(nft, name));
        Assert.Equal(present, FirewallService.KernelHasRule(ipt, name));
    }

    [Fact]
    public void AnIpBlockGoesBackToTheHeadOfItsChain()
    {
        var inbound = FirewallService.BuildRestoreCommands(IpBlock("203.0.113.9", inbound: true), AllTools);
        var outbound6 = FirewallService.BuildRestoreCommands(IpBlock("2001:db8::7", inbound: false), AllTools);

        Assert.Equal(
            new[] { "/usr/sbin/nft", "insert", "rule", "inet", "networksentinel", "input",
                    "ip", "saddr", "203.0.113.9", "counter", "drop", "comment", "\"NetworkSentinel-IP-203.0.113.9-In\"" },
            Assert.Single(inbound));
        Assert.Equal(
            new[] { "/usr/sbin/nft", "insert", "rule", "inet", "networksentinel", "output",
                    "ip6", "daddr", "2001:db8::7", "counter", "drop", "comment", "\"NetworkSentinel-IP-2001_db8__7-Out\"" },
            Assert.Single(outbound6));
    }

    [Fact]
    public void IptablesBlocksUseTheirOwnFamilysTool()
    {
        var v4 = FirewallService.BuildRestoreCommands(IpBlock("203.0.113.9", true, backend: "iptables"), AllTools);
        var v6 = FirewallService.BuildRestoreCommands(IpBlock("2001:db8::7", true, backend: "iptables"), AllTools);

        Assert.Equal(
            new[] { "/usr/sbin/iptables", "-I", "INPUT", "1", "-s", "203.0.113.9", "-j", "DROP",
                    "-m", "comment", "--comment", "NetworkSentinel-IP-203.0.113.9-In" },
            Assert.Single(v4));
        Assert.Equal("/usr/sbin/ip6tables", Assert.Single(v6)[0]);
    }

    [Fact]
    public void APortBlockIsRebuilt()
    {
        var rule = new FirewallRuleInfo
        {
            Name = FirewallService.PortRuleName(23, "TCP", true),
            IsBlock = true,
            Direction = FirewallDirection.Inbound,
            LocalPorts = "23",
            Protocol = "TCP",
            Kind = FirewallRuleKind.PortBlock,
            Backend = "nft"
        };

        Assert.Equal(
            new[] { "/usr/sbin/nft", "insert", "rule", "inet", "networksentinel", "input",
                    "tcp", "dport", "23", "counter", "drop", "comment", "\"NetworkSentinel-Port-TCP-23-In\"" },
            Assert.Single(FirewallService.BuildRestoreCommands(rule, AllTools)));
    }

    [Fact]
    public void AConfigRuleIsAppendedNotInserted()
    {
        var rule = new FirewallRuleInfo
        {
            Name = "NetworkSentinel-Rule-ssh",
            Label = "ssh",
            IsBlock = false,
            Direction = FirewallDirection.Inbound,
            LocalPorts = "22",
            Protocol = "TCP",
            Kind = FirewallRuleKind.Custom,
            Backend = "nft"
        };

        var nft = Assert.Single(FirewallService.BuildRestoreCommands(rule, AllTools));
        Assert.Equal("add", nft[1]);
        Assert.Equal("accept", nft[^3]);
        Assert.Equal("\"NetworkSentinel-Rule-ssh\"", nft[^1]);

        var ipt = Assert.Single(FirewallService.BuildRestoreCommands(
            new FirewallRuleInfo
            {
                Name = rule.Name, Label = rule.Label, IsBlock = false, Direction = rule.Direction,
                LocalPorts = "22", Protocol = "TCP", Kind = FirewallRuleKind.Custom, Backend = "iptables"
            }, AllTools));
        Assert.Equal(new[] { "/usr/sbin/iptables", "-A", "INPUT" }, ipt[..3]);
        Assert.Contains("--dport", ipt);
        Assert.Equal("ACCEPT", ipt[Array.IndexOf(ipt, "-j") + 1]);
    }

    [Fact]
    public void TheProbeLogRuleComesBackToo()
    {
        var rule = new FirewallRuleInfo
        {
            Name = FirewallService.ProbeLogRuleName,
            Direction = FirewallDirection.Inbound,
            Protocol = "TCP",
            Kind = FirewallRuleKind.Other,
            Backend = "nft"
        };

        var argv = Assert.Single(FirewallService.BuildRestoreCommands(rule, AllTools));
        Assert.Contains("log", argv);
        Assert.Equal($"\"{FirewallService.ProbeLogRuleName}\"", argv[^1]);
    }

    [Theory]
    [InlineData("Error: No such file or directory\nlist table inet networksentinel\n           ^^^^^^^^^^^^^^", true)]
    [InlineData("Error: Could not process rule: No such file or directory", true)]
    [InlineData("sudo: a password is required", false)]
    [InlineData("No silent elevation available.", false)]
    [InlineData("netlink: Error: cache initialization failed: Operation not permitted", false)]
    [InlineData("", false)]
    public void OnlyNftsOwnAnswerMeansTheTableIsGone(string message, bool missing)
        => Assert.Equal(missing, FirewallService.LooksLikeMissingTable(message));

    private static PreventionService Prevention(AllowlistService allowlist,
        Func<string, IReadOnlyCollection<string>?, bool>? sshOperator = null)
    {
        var prevention = new PreventionService(new FirewallService(), allowlist, new AppSettings())
        {
            ResolverCheckOverride = _ => false,
            IsSshOperator = sshOperator
        };
        return prevention;
    }

    [Fact]
    public void AnAutoBlockOnSomeoneWhoHasSinceLoggedInStaysOut()
    {
        var prevention = Prevention(new AllowlistService(), sshOperator: (ip, _) => ip == "203.0.113.9");
        var auto = IpBlock("203.0.113.9", true, description: PreventionService.AutoBlockReasonPrefix + "High · Scan: x");

        Assert.NotNull(prevention.WhyNotRestore(auto));
        Assert.Null(prevention.WhyNotRestore(IpBlock("203.0.113.10", true,
            description: PreventionService.AutoBlockReasonPrefix + "High · Scan: x")));
    }

    [Fact]
    public void AnAllowlistedAutoBlockStaysOut()
    {
        var allowlist = new AllowlistService();
        Assert.True(allowlist.TryAddIp("203.0.113.44", out _));
        var prevention = Prevention(allowlist);

        Assert.NotNull(prevention.WhyNotRestore(
            IpBlock("203.0.113.44", true, description: PreventionService.AutoBlockReasonPrefix + "High · Scan: x")));
    }

    [Fact]
    public void ABlockMadeByHandAlwaysComesBack()
    {
        // The operator chose it, possibly overriding the allowlist on purpose.
        var prevention = Prevention(new AllowlistService(), sshOperator: (_, _) => true);

        Assert.Null(prevention.WhyNotRestore(IpBlock("203.0.113.9", true, description: "Blocked by hand")));
    }
}
