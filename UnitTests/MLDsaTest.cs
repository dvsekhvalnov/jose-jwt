#if NET10_0_OR_GREATER
using System;
using System.Security.Cryptography;
using System.Text;
using Jose;
using Xunit;
using Xunit.Sdk;

namespace UnitTests
{
    public class MLDsaTest
    {
        [Theory]
        [InlineData("ML-DSA-44")]
        [InlineData("ML-DSA-65")]
        [InlineData("ML-DSA-87")]
        public void SignAndVerify(string algorithmName)
        {
            Skip.IfNot(MLDsa.IsSupported, "ML-DSA is not supported on this platform.");

            MLDsaAlgorithm algorithm = AlgorithmFromName(algorithmName);
            JwsAlgorithm jwsAlgorithm = JwsFromName(algorithmName);
            using MLDsa privateKey = MLDsa.GenerateKey(algorithm);
            using MLDsa publicKey = MLDsa.ImportMLDsaPublicKey(algorithm, privateKey.ExportMLDsaPublicKey());
            var settings = new JwtSettings().RegisterJws(jwsAlgorithm, new MLDsaUsingAlgorithm(algorithm));

            string token = JWT.Encode("{\"sub\":\"local-test\"}", privateKey, jwsAlgorithm, settings: settings);
            string[] parts = token.Split('.');
            byte[] securedInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            byte[] signature = DecodeBase64Url(parts[2]);

            Assert.Equal("{\"sub\":\"local-test\"}", JWT.Decode(token, publicKey, jwsAlgorithm, settings: settings));
            Assert.True(publicKey.VerifyData(securedInput, signature, Array.Empty<byte>()));
        }

        [Theory]
        [InlineData("ML-DSA-44")]
        [InlineData("ML-DSA-65")]
        [InlineData("ML-DSA-87")]
        public void AlgorithmMustBeOptedIn(string algorithmName)
        {
            Skip.IfNot(MLDsa.IsSupported, "ML-DSA is not supported on this platform.");

            JwsAlgorithm jwsAlgorithm = JwsFromName(algorithmName);
            MLDsaAlgorithm algorithm = AlgorithmFromName(algorithmName);
            using MLDsa privateKey = MLDsa.GenerateKey(algorithm);
            using MLDsa publicKey = MLDsa.ImportMLDsaPublicKey(algorithm, privateKey.ExportMLDsaPublicKey());
            var settings = new JwtSettings().RegisterJws(jwsAlgorithm, new MLDsaUsingAlgorithm(algorithm));
            string token = JWT.Encode("payload", privateKey, jwsAlgorithm, settings: settings);

            Assert.Throws<JoseException>(() => JWT.Encode("payload", privateKey, jwsAlgorithm));
            Assert.Throws<InvalidAlgorithmException>(() => JWT.Decode(token, publicKey, jwsAlgorithm));
        }

        [Fact]
        public void KeyMustMatchSelectedVariant()
        {
            Skip.IfNot(MLDsa.IsSupported, "ML-DSA is not supported on this platform.");

            using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            var settings = new JwtSettings().RegisterJws(JwsAlgorithm.ML_DSA_44,
                new MLDsaUsingAlgorithm(MLDsaAlgorithm.MLDsa44));

            Assert.Throws<ArgumentException>(() => JWT.Encode("payload", key, JwsAlgorithm.ML_DSA_44, settings: settings));
            Assert.Throws<ArgumentException>(() => new MLDsaUsingAlgorithm(MLDsaAlgorithm.MLDsa44)
                .Verify(Array.Empty<byte>(), Array.Empty<byte>(), key));
        }

        private static MLDsaAlgorithm AlgorithmFromName(string name) => name switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(name))
        };

        private static JwsAlgorithm JwsFromName(string name) => name switch
        {
            "ML-DSA-44" => JwsAlgorithm.ML_DSA_44,
            "ML-DSA-65" => JwsAlgorithm.ML_DSA_65,
            "ML-DSA-87" => JwsAlgorithm.ML_DSA_87,
            _ => throw new ArgumentOutOfRangeException(nameof(name))
        };

        private static byte[] DecodeBase64Url(string value)
        {
            string padded = value.Replace('-', '+').Replace('_', '/');
            padded += new string('=', (4 - padded.Length % 4) % 4);
            return Convert.FromBase64String(padded);
        }
    }
}
#endif
