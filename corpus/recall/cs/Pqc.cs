using System.Security.Cryptography;

namespace Payments.Pqc;

public static class HybridEnvelope
{
    public static (byte[] PublicKey, byte[] PrivateKey) MakeMlKemKeyPair()
    {
        byte[] publicKey;
        byte[] privateKey;
        MlKem.GenerateKey(MlKemAlgorithm.MlKem768, out publicKey, out privateKey);
        return (publicKey, privateKey);
    }

    public static byte[] MakeMlDsaPublicKey()
    {
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        return mlDsa.ExportMlDsaPublicKey();
    }
}
