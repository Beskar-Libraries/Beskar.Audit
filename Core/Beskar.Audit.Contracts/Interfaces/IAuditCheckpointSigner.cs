using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Cryptographically signs and verifies audit chain checkpoint payloads.
/// </summary>
public interface IAuditCheckpointSigner
{
   /// <summary>Identifier of the signing key used to produce signatures.</summary>
   public string KeyId { get; }

   /// <summary>Cryptographic algorithm used by this signer.</summary>
   public AuditCheckpointAlgorithm Algorithm { get; }

   /// <summary>Signs <paramref name="payload"/> and returns the raw signature bytes.</summary>
   public byte[] Sign(ReadOnlySpan<byte> payload);

   /// <summary>Verifies <paramref name="signature"/> against <paramref name="payload"/> using constant-time or asymmetric verification.</summary>
   public bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature);
}
