using System.Security.Cryptography;
using Org.BouncyCastle.Pqc.Crypto.MLDsa;
using Org.BouncyCastle.Security;

namespace Relay.Pqc;

/// <summary>
/// Provisions the post-quantum material for the relay fleet: ML-KEM
/// for encapsulation, ML-DSA for the fleet identity. ECDsa stays the
/// fallback until the pilot exits.
/// </summary>
public sealed class PqcKeyExchange
{
    public byte[] ProvisionKemKey()
    {
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        return kem.ExportEncapsulationKey();
    }

    public byte[] ProvisionKemKeyLowTier()
    {
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem512);
        return kem.ExportEncapsulationKey();
    }

    public byte[] ProvisionKemKeyHighTier()
    {
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        return kem.ExportEncapsulationKey();
    }

    public byte[] ProvisionIdentityKey()
    {
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_65));
        var keyPair = (Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters)generator.GenerateKeyPair().Private;
        return keyPair.GetEncoded();
    }

    public byte[] FallbackIdentityKey()
    {
        using var ecdsa = ECDsa.Create();
        return ecdsa.ExportSubjectPublicKeyInfo();
    }

    public byte[] DeriveChannelKey(ReadOnlySpan<byte> sharedSecret)
    {
        return HKDF.SHA256(HashAlgorithmName.SHA256, sharedSecret, "relay-channel"u8, 32);
    }

    public byte[] HashHandshake(ReadOnlySpan<byte> transcript)
    {
        return SHA256.HashData(transcript);
    }
}
