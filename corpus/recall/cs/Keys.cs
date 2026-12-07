using System.Security.Cryptography;

namespace Payments.Keys;

public static class Keys
{
    public static byte[] MakeLegacyLicenseKey()
    {
        using var rsa = RSA.Create();
        rsa.KeySize = 1024;
        return rsa.ExportRSAPublicKey();
    }

    public static byte[] MakeServiceKey()
    {
        using var rsa = RSA.Create();
        rsa.KeySize = 2048;
        return rsa.ExportRSAPublicKey();
    }

    public static byte[] MakeDeviceKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.ExportECPrivateKey();
    }

    public static byte[] MakeLegacyDeviceKey()
    {
        using var dsa = DSA.Create();
        dsa.KeySize = 1024;
        return dsa.ExportParameters(false).P;
    }
}
