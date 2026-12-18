using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Cryptographic signing algorithm used to anchor audit chain checkpoints.
/// </summary>
[FastEnum]
public enum AuditCheckpointAlgorithm : byte
{
   /// <summary>Symmetric keyed HMAC-SHA256 signature.</summary>
   HmacSha256 = 0,

   /// <summary>Asymmetric ECDSA NIST P-256 (ES256) signature verifiable offline with a public key.</summary>
   EcdsaP256 = 1
}
