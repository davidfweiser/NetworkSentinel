using System.IO;
using System.Net;
using System.Text.Json;

namespace NetworkSentinel.Services;

/// <summary>
/// Addresses people actually administer this machine from — over Remote Desktop, SMB,
/// WinRM or SSH — which auto-block leaves alone. Without it the operator's own address
/// was fair game: four mistyped passwords from a public IP within ten minutes raise a
/// High logon burst, and the default auto-block level then firewalls them off the box
/// for a day, in both directions, taking the session they were typing into with it.
///
/// An address counts when it has <em>authenticated</em>, never merely connected: an
/// attacker's brute-force connections are established TCP sessions too. It counts for
/// the accounts that logged on from it, which is what a failed-logon burst is held
/// against: a logon as one account does not excuse guesses at another. Two sources,
/// both of which take the address from the connection rather than from the client:
/// <list type="bullet">
/// <item>successful remote logons in the last <see cref="RememberFor"/>, from 4624
/// events in the Security log (see <see cref="AuthLogMonitor"/>) — as they happen, and
/// read back from the log at start so a session that began before this process did still
/// counts — kept on disk so a restart does not forget them;</item>
/// <item>the SSH session this process itself was started from (SSH_CONNECTION), as when
/// the terminal UI runs over Windows' OpenSSH server.</item>
/// </list>
/// Remote Desktop's own session list is not a source. The client address it reports
/// (WTS_CLIENT_ADDRESS) is whatever the client said it was: Microsoft documents that it
/// may not be the address that connected and must not be used to authenticate anyone,
/// so a modified client could shield any address it liked. Behind NAT it is the client's
/// private address anyway, which auto-block never acts on.
///
/// OpenSSH logons are otherwise not seen: the Security log records them with no client
/// address, and OpenSSH's own event channel can be written to by any local process, so
/// an "Accepted" line there proves nothing.
///
/// The remembered logons live in the data directory, which every local user can write
/// to (see <see cref="AppPaths"/>) — the same standing as the allowlist beside it, which
/// already decides what auto-block may touch.
///
/// Like the console's own operator shield, this only stops the machine deciding on its
/// own; blocking an address by hand still works.
/// </summary>
public sealed class RemoteLogonShield
{
    /// <summary>How long a successful logon keeps its address shielded.</summary>
    public static readonly TimeSpan RememberFor = TimeSpan.FromDays(30);

    private const int MaxRemembered = 256;

    private readonly string _storePath;
    private readonly object _gate = new();

    /// <summary>Address → account (see <see cref="AccountKey"/>) → when it last logged on from there.</summary>
    private readonly Dictionary<string, Dictionary<string, DateTime>> _logins = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The clock; tests move it.</summary>
    internal Func<DateTime> UtcNow { get; set; } = () => DateTime.UtcNow;

    public RemoteLogonShield()
        : this(Path.Combine(AppPaths.DataDirectory, "remote-logons.json"))
    {
    }

    internal RemoteLogonShield(string storePath)
    {
        _storePath = storePath;
        Load();
    }

    /// <summary>
    /// The account a logon event names, in the one spelling both sides of a comparison
    /// use, or "" when it names none. Windows takes an account in several forms —
    /// "alice", "CONTOSO\alice", "alice@contoso.com" — and in any letter case, and a
    /// failed logon (4625) records what was typed where a successful one (4624) records
    /// the account's own name. Compare the results case-insensitively.
    /// </summary>
    internal static string AccountKey(string? name)
    {
        var value = (name ?? "").Trim();
        var slash = value.LastIndexOf('\\');
        if (slash >= 0)
            value = value[(slash + 1)..];
        var at = value.IndexOf('@');
        if (at >= 0)
            value = value[..at];
        value = value.Trim();
        return value == "-" ? "" : value;
    }

    /// <summary>What a logon event can name as an account: something, of sane length, printable.</summary>
    private static bool IsAccountName(string key) =>
        key.Length is > 0 and <= 256 && !key.Any(char.IsControl);

    /// <summary>Remembers a successful remote logon as <paramref name="account"/> from <paramref name="ip"/>.</summary>
    public void RecordLogin(string ip, string account) => RecordLogins(new[] { (ip, account, UtcNow()) });

    /// <summary>
    /// Remembers several logons, each at its own time — what the Security log still holds
    /// when this process starts — with one write to disk rather than one per logon.
    /// </summary>
    public void RecordLogins(IEnumerable<(string Ip, string Account, DateTime AtUtc)> logons)
    {
        lock (_gate)
        {
            var changed = false;
            foreach (var (ip, account, at) in logons)
                changed |= AddLocked(ip, account, at);
            if (changed)
                SaveLocked();
        }
    }

    private bool AddLocked(string ip, string account, DateTime atUtc)
    {
        var key = AccountKey(account);
        if (!IsAccountName(key))
            return false;
        if (!FirewallService.TryNormalizeIp(ip, out var normalized, out _))
            return false;
        // Never auto-blocked in the first place, so not worth a line on disk.
        if (FirewallService.IsPrivateOrLocal(normalized))
            return false;
        // Read back from a log that reaches further than the shield remembers.
        if (UtcNow() - atUtc > RememberFor)
            return false;

        if (!_logins.TryGetValue(normalized, out var accounts))
            _logins[normalized] = accounts = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        if (accounts.TryGetValue(key, out var known) && known >= atUtc)
            return false;
        accounts[key] = atUtc;
        return true;
    }

    /// <summary>
    /// Shields the client of the SSH session this process runs in, if it runs in one.
    /// OpenSSH sets SSH_CONNECTION ("client port server port") only after authentication.
    /// </summary>
    public void RecordCurrentProcessSession()
    {
        foreach (var name in new[] { "SSH_CONNECTION", "SSH_CLIENT" })
        {
            var value = Environment.GetEnvironmentVariable(name);
            var client = value?.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (client != null && IPAddress.TryParse(client, out _))
            {
                RecordLogin(client, Environment.UserName);
                return;
            }
        }
    }

    /// <summary>
    /// Whether someone logged on remotely from <paramref name="ip"/> within
    /// <see cref="RememberFor"/>. Given <paramref name="accounts"/> — the accounts a
    /// failed-logon burst tried — only when every one of them is an account that did:
    /// someone with a logon here guessing Administrator's password from the same address
    /// is not the operator mistyping their own. An empty list, or an attempt that named no
    /// account (""), is never shielded.
    /// </summary>
    public bool IsShielded(string ip, IReadOnlyCollection<string>? accounts = null)
    {
        if (accounts is { Count: 0 })
            return false;
        if (!FirewallService.TryNormalizeIp(ip, out var normalized, out _))
            return false;

        lock (_gate)
        {
            if (!_logins.TryGetValue(normalized, out var remembered))
                return false;

            var now = UtcNow();
            var loggedOn = remembered.Where(kv => now - kv.Value <= RememberFor).Select(kv => kv.Key)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            return accounts == null
                ? loggedOn.Count > 0
                : accounts.All(a => loggedOn.Contains(AccountKey(a)));
        }
    }

    private void PruneLocked()
    {
        var now = UtcNow();
        foreach (var accounts in _logins.Values)
        {
            foreach (var stale in accounts.Where(kv => now - kv.Value > RememberFor).Select(kv => kv.Key).ToList())
                accounts.Remove(stale);
        }

        // Oldest first past the cap; a busy jump host does not need its whole history.
        var logins = _logins.SelectMany(ip => ip.Value.Select(a => (Ip: ip.Key, Account: a.Key, At: a.Value))).ToList();
        if (logins.Count > MaxRemembered)
        {
            foreach (var oldest in logins.OrderBy(l => l.At).Take(logins.Count - MaxRemembered))
                _logins[oldest.Ip].Remove(oldest.Account);
        }

        foreach (var empty in _logins.Where(kv => kv.Value.Count == 0).Select(kv => kv.Key).ToList())
            _logins.Remove(empty);
    }

    private void Load()
    {
        lock (_gate)
        {
            MergeFromDiskLocked();
            PruneLocked();
        }
    }

    /// <summary>
    /// Takes in what the file holds, keeping the later of two times for one logon. The
    /// desktop app and the web service each keep a shield over the same file, so a save
    /// that wrote only its own set would drop every logon the other one had recorded.
    /// </summary>
    private void MergeFromDiskLocked()
    {
        try
        {
            if (!File.Exists(_storePath)) return;
            // { address: { account: last logon } }. A file from before accounts were
            // recorded ({ address: last logon }) does not parse as this and is dropped:
            // it cannot say whose logons it vouches for.
            var saved = JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, DateTime>>>(
                File.ReadAllText(_storePath));
            if (saved == null) return;
            foreach (var (ip, accounts) in saved)
            {
                if (accounts == null || !FirewallService.TryNormalizeIp(ip, out var normalized, out _))
                    continue;
                foreach (var (account, at) in accounts)
                {
                    var key = AccountKey(account);
                    if (!IsAccountName(key))
                        continue;
                    if (!_logins.TryGetValue(normalized, out var known))
                        _logins[normalized] = known = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
                    var utc = DateTime.SpecifyKind(at, DateTimeKind.Utc);
                    if (!known.TryGetValue(key, out var was) || utc > was)
                        known[key] = utc;
                }
            }
        }
        catch
        {
            // A damaged or older file only means going on without the logons it held.
        }
    }

    private void SaveLocked()
    {
        try
        {
            MergeFromDiskLocked();
            PruneLocked();
            Directory.CreateDirectory(Path.GetDirectoryName(_storePath)!);
            AppPaths.WriteAtomic(_storePath, JsonSerializer.Serialize(_logins));
        }
        catch
        {
            // Best effort: the in-memory set still protects until the next restart.
        }
    }
}
