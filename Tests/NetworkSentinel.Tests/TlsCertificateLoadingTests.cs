using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetworkSentinel.Services;
using Xunit;

namespace NetworkSentinel.Tests;

/// <summary>
/// The web console's certificate, as ACME tooling leaves it on disk: a PEM pair or a
/// .pfx. Loading is not enough on Windows — SChannel refuses a key it cannot reach, which
/// only shows when a handshake is attempted — so each case serves one.
/// </summary>
public class TlsCertificateLoadingTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ns-tls-" + Guid.NewGuid().ToString("N"));
    private readonly X509Certificate2 _issued;

    public TlsCertificateLoadingTests()
    {
        Directory.CreateDirectory(_dir);
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false)); // server authentication
        _issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    public void Dispose()
    {
        _issued.Dispose();
        try { Directory.Delete(_dir, recursive: true); } catch { /* temp */ }
    }

    [Fact]
    public async Task APemPairLoadsAndServesTls()
    {
        var cert = Path.Combine(_dir, "fullchain.pem");
        var key = Path.Combine(_dir, "key.pem");
        File.WriteAllText(cert, _issued.ExportCertificatePem());
        File.WriteAllText(key, _issued.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());

        Assert.True(TlsCertificateProvider.TryLoad(cert, key, "", out var loaded, out var error), error);
        using (loaded)
        {
            Assert.Equal(_issued.Thumbprint, loaded!.Thumbprint);
            await AssertServesTls(loaded);
        }
    }

    [Theory]
    [InlineData("s3cret")]
    [InlineData("")] // what the app passes when no password is configured
    public async Task APfxLoadsAndServesTls(string password)
    {
        var pfx = Path.Combine(_dir, "cert.pfx");
        File.WriteAllBytes(pfx, _issued.Export(X509ContentType.Pkcs12, password.Length > 0 ? password : null));

        Assert.True(TlsCertificateProvider.TryLoad(pfx, "", password, out var loaded, out var error), error);
        using (loaded)
        {
            Assert.Equal(_issued.Thumbprint, loaded!.Thumbprint);
            await AssertServesTls(loaded);
        }
    }

    [Fact]
    public void ACertificateWithoutItsKeyIsRefused()
    {
        // No key path given, and no key in the certificate file either.
        var pem = Path.Combine(_dir, "cert-only.pem");
        File.WriteAllText(pem, _issued.ExportCertificatePem());

        Assert.False(TlsCertificateProvider.TryLoad(pem, "", "", out _, out var error));
        Assert.NotEmpty(error);
    }

    private static async Task AssertServesTls(X509Certificate2 certificate)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var serverSide = Task.Run(async () =>
            {
                using var accepted = await listener.AcceptTcpClientAsync();
                await using var tls = new SslStream(accepted.GetStream());
                await tls.AuthenticateAsServerAsync(certificate);
                await tls.WriteAsync(new byte[] { 42 });
            });

            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port);
            await using var clientTls = new SslStream(client.GetStream(), false, (_, presented, _, _) =>
                presented != null && presented.GetCertHashString() == certificate.GetCertHashString());
            await clientTls.AuthenticateAsClientAsync("localhost");

            var buffer = new byte[1];
            Assert.Equal(1, await clientTls.ReadAsync(buffer));
            Assert.Equal(42, buffer[0]);
            await serverSide.WaitAsync(TimeSpan.FromSeconds(30));
        }
        finally
        {
            listener.Stop();
        }
    }
}
