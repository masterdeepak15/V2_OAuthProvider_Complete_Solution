using System.Security.Cryptography;
using System.Text;

namespace OAuthProviderV2.Services.Connect;

/// <summary>AES-256-GCM with a key from env var CONNECT_DATA_KEY (config Connect:DataKey, base64 of 32 bytes).</summary>
public sealed class ConnectCrypto
{
    private readonly byte[] _key;

    public ConnectCrypto(byte[] key)
    {
        if (key.Length != 32) throw new ArgumentException("Connect data key must be 32 bytes.");
        _key = key;
    }

    public static ConnectCrypto FromConfig(IConfiguration cfg, bool isDevelopment)
    {
        var raw = cfg["Connect:DataKey"];
        if (string.IsNullOrWhiteSpace(raw))
        {
            if (!isDevelopment)
                throw new InvalidOperationException(
                    "Connect__DataKey (CONNECT_DATA_KEY) must be set: base64 of 32 random bytes (openssl rand -base64 32).");
            // Development only: stable throw-away key so the app starts.
            return new ConnectCrypto(SHA256.HashData(Encoding.UTF8.GetBytes("dev-only-connect-key")));
        }
        byte[] key;
        try { key = Convert.FromBase64String(raw.Trim()); }
        catch (FormatException) { throw new InvalidOperationException("Connect__DataKey is not valid base64."); }
        if (key.Length != 32)
            throw new InvalidOperationException("Connect__DataKey must decode to exactly 32 bytes.");
        return new ConnectCrypto(key);
    }

    public string Encrypt(string plaintext, string context)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var pt = Encoding.UTF8.GetBytes(plaintext);
        var ct = new byte[pt.Length];
        var tag = new byte[16];
        using var gcm = new AesGcm(_key, 16);
        gcm.Encrypt(nonce, pt, ct, tag, Encoding.UTF8.GetBytes(context));
        var all = new byte[12 + 16 + ct.Length];
        nonce.CopyTo(all, 0); tag.CopyTo(all, 12); ct.CopyTo(all, 28);
        return Convert.ToBase64String(all);
    }

    /// <summary>Returns null if the data is tampered, wrong context, or wrong key.</summary>
    public string? Decrypt(string encoded, string context)
    {
        try
        {
            var all = Convert.FromBase64String(encoded);
            if (all.Length < 28) return null;
            var nonce = all.AsSpan(0, 12);
            var tag = all.AsSpan(12, 16);
            var ct = all.AsSpan(28);
            var pt = new byte[ct.Length];
            using var gcm = new AesGcm(_key, 16);
            gcm.Decrypt(nonce, ct, tag, pt, Encoding.UTF8.GetBytes(context));
            return Encoding.UTF8.GetString(pt);
        }
        catch (Exception e) when (e is CryptographicException or FormatException) { return null; }
    }
}
