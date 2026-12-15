using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace NetworkSentinel.Services;

/// <summary>
/// Sends sd_notify(3) messages to systemd over the datagram socket it names in
/// <c>NOTIFY_SOCKET</c>. Written out here rather than taken from
/// Microsoft.Extensions.Hosting.Systemd, which sends READY=1 but no watchdog pings, and
/// would be one more dependency to ship in every package.
/// </summary>
public sealed class SystemdNotifier : IDisposable
{
    private readonly Socket _socket;
    private readonly UnixDomainSocketEndPoint _endpoint;

    internal SystemdNotifier(string notifySocket)
    {
        // A leading '@' names a socket in Linux's abstract namespace, which the kernel
        // spells with a leading NUL.
        var path = notifySocket.StartsWith('@') ? "\0" + notifySocket[1..] : notifySocket;
        _endpoint = new UnixDomainSocketEndPoint(path);
        _socket = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
    }

    /// <summary>
    /// The notifier for the socket systemd passed, or null when nothing is listening:
    /// run by hand, under another init system, or on Windows.
    /// </summary>
    public static SystemdNotifier? FromEnvironment()
    {
        var socket = Environment.GetEnvironmentVariable("NOTIFY_SOCKET");
        if (string.IsNullOrEmpty(socket) || socket[0] is not ('/' or '@'))
            return null;

        try
        {
            return new SystemdNotifier(socket);
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Sends one message, such as <c>WATCHDOG=1</c>. False if it could not be sent.</summary>
    public bool Send(string state)
    {
        try
        {
            _socket.SendTo(Encoding.UTF8.GetBytes(state), _endpoint);
            return true;
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            return false;
        }
    }

    /// <summary>
    /// The unit's WatchdogSec, from <c>WATCHDOG_USEC</c>, or null when systemd is not
    /// watching this process.
    /// </summary>
    public static TimeSpan? WatchdogTimeout() => ParseWatchdogTimeout(
        Environment.GetEnvironmentVariable("WATCHDOG_USEC"),
        Environment.GetEnvironmentVariable("WATCHDOG_PID"),
        Environment.ProcessId);

    internal static TimeSpan? ParseWatchdogTimeout(string? usec, string? pid, int ownPid)
    {
        if (!long.TryParse(usec, NumberStyles.None, CultureInfo.InvariantCulture, out var micros) ||
            micros <= 0 || micros > TimeSpan.MaxValue.Ticks / TimeSpan.TicksPerMicrosecond)
        {
            return null;
        }

        // systemd names the process it is watching. Any other process that sees these
        // variables inherited them, and its pings would be refused anyway.
        if (!string.IsNullOrEmpty(pid) &&
            (!int.TryParse(pid, NumberStyles.None, CultureInfo.InvariantCulture, out var watched) || watched != ownPid))
        {
            return null;
        }

        return TimeSpan.FromTicks(micros * TimeSpan.TicksPerMicrosecond);
    }

    public void Dispose() => _socket.Dispose();
}
