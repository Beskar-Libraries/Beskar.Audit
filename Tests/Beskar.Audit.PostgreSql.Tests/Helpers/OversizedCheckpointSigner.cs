using System.Security.Cryptography;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.PostgreSql.Tests.Helpers;

internal sealed class OversizedCheckpointSigner(string keyId, int signatureLengthBytes = 200) : IAuditCheckpointSigner
{
   public string KeyId { get; } = keyId;

   public AuditCheckpointAlgorithm Algorithm => AuditCheckpointAlgorithm.HmacSha256;

   public byte[] Sign(ReadOnlySpan<byte> payload)
   {
      var digest = SHA256.HashData(payload);
      var signature = new byte[signatureLengthBytes];

      for (var i = 0; i < signature.Length; i++)
      {
         signature[i] = digest[i % digest.Length];
      }

      return signature;
   }

   public bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature)
   {
      if (signature.Length != signatureLengthBytes)
      {
         return false;
      }

      var expected = Sign(payload);

      return CryptographicOperations.FixedTimeEquals(expected, signature);
   }
}
