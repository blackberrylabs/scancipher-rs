using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pqc.Asymmetric.Dilithium;
using Org.BouncyCastle.Security;

namespace Shop.Payments;

/// Order signing via the BouncyCastle PQ suite.
public static class BouncyPqc
{
    public static AsymmetricCipherKeyPair NewSigningPair()
    {
        var generator = new DilithiumKeyPairGenerator();
        var parameters = new DilithiumKeyGenerationParameters(SecureRandom.Instance, DilithiumParameters.Dilithium2);
        generator.Init(parameters);
        return generator.GenerateKeyPair();
    }
}
