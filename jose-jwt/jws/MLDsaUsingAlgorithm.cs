#if NET10_0_OR_GREATER
using System;
using System.Security.Cryptography;

namespace Jose
{
    /// <summary>
    /// JWS signing and verification using the .NET ML-DSA implementation.
    /// Register an instance with JwtSettings to opt in to an ML-DSA algorithm.
    /// </summary>
    public class MLDsaUsingAlgorithm : IJwsAlgorithm
    {
        private readonly MLDsaAlgorithm algorithm;

        public MLDsaUsingAlgorithm(MLDsaAlgorithm algorithm)
        {
            this.algorithm = algorithm ?? throw new ArgumentNullException(nameof(algorithm));
        }

        public byte[] Sign(byte[] securedInput, object key)
        {
            var mldsa = EnsureKey(key);
            return mldsa.SignData(securedInput, Array.Empty<byte>());
        }

        public bool Verify(byte[] signature, byte[] securedInput, object key)
        {
            var mldsa = EnsureKey(key);
            return mldsa.VerifyData(securedInput, signature, Array.Empty<byte>());
        }

        private MLDsa EnsureKey(object key)
        {
            if (key is not MLDsa mldsa)
            {
                throw new ArgumentException("MLDsaUsingAlgorithm expects a key of type MLDsa.", nameof(key));
            }

            if (mldsa.Algorithm != algorithm)
            {
                throw new ArgumentException($"MLDsaUsingAlgorithm expects a key for {algorithm.Name}.", nameof(key));
            }

            return mldsa;
        }
    }
}
#endif
