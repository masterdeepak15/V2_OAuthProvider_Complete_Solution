using System.Collections.Concurrent;

namespace OAuthProviderV2.Services.Connect;

/// <summary>Fixed-window per-IP limiter for /connect (no long blocks; 429 + Retry-After).</summary>
public static class ConnectRateLimiter
{
    private static readonly ConcurrentDictionary<string, (int count, DateTime windowStart)> Hits = new();
    public static Func<DateTime> Clock = () => DateTime.UtcNow;      // tests may replace

    /// <summary>Returns the bucket name and limit/minute for a path, or null if the path is not rate-limited here.</summary>
    public static (string bucket, int perMinute)? Classify(string lowerPath)
    {
        if (lowerPath.StartsWith("/connect/v1/start/")) return ("start", 20);
        if (lowerPath == "/connect/v1/claim") return ("claim", 20);
        if (lowerPath == "/connect/v1/refresh") return ("refresh", 60);
        if (lowerPath == "/connect/v1/providers") return ("providers", 60);
        if (lowerPath == "/connect/v1/revoke") return ("revoke", 60);
        if (lowerPath.StartsWith("/connect/callback/")) return ("callback", 60);
        if (lowerPath.StartsWith("/connect")) return ("other", 60);
        return null;
    }

    /// <summary>True if allowed. Otherwise retryAfterSeconds says how long to wait.</summary>
    public static bool TryAcquire(string ip, string bucket, int perMinute, out int retryAfterSeconds)
    {
        var now = Clock();
        var key = $"{ip}|{bucket}";
        var entry = Hits.AddOrUpdate(key,
            _ => (1, now),
            (_, cur) => (now - cur.windowStart).TotalSeconds >= 60 ? (1, now) : (cur.count + 1, cur.windowStart));
        retryAfterSeconds = Math.Max(1, 60 - (int)(now - entry.windowStart).TotalSeconds);
        if (Hits.Count > 50_000) Purge(now);
        return entry.count <= perMinute;
    }

    public static void Reset() => Hits.Clear();

    private static void Purge(DateTime now)
    {
        foreach (var kv in Hits)
            if ((now - kv.Value.windowStart).TotalSeconds >= 60) Hits.TryRemove(kv.Key, out _);
    }
}
