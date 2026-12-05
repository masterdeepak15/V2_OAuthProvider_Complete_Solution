using System.Net;
using System.Net.Sockets;

namespace OAuthProviderV2.Services.Connect;

/// <summary>Blocks server-to-server calls to private / loopback / link-local addresses (SSRF, DNS rebinding).</summary>
public static class SsrfGuard
{
    public static bool IsPublic(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (IPAddress.IsLoopback(a)) return false;
        var b = a.GetAddressBytes();
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            return !(b[0] == 0 || b[0] == 10 || b[0] >= 224
                || (b[0] == 100 && b[1] is >= 64 and <= 127)       // CGNAT
                || (b[0] == 169 && b[1] == 254)                    // link-local / metadata
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)
                || (b[0] == 198 && b[1] is 18 or 19));
        }
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
            return !(a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6Multicast || a.IsIPv6UniqueLocal
                     || a.Equals(IPAddress.IPv6None) || a.Equals(IPAddress.IPv6Any));
        return false;
    }

    /// <summary>Handler callback: resolve, drop non-public addresses, connect only to what is left.</summary>
    public static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext ctx, CancellationToken ct)
    {
        var addrs = (await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct)).Where(IsPublic).ToArray();
        if (addrs.Length == 0) throw new HttpRequestException("blocked destination");
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(addrs, ctx.DnsEndPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    }
}
