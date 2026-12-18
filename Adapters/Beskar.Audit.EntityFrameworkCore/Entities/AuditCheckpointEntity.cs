using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.EntityFrameworkCore.Entities;

/// <summary>
/// Persisted cryptographically signed checkpoint anchoring a scope's hash chain.
/// </summary>
public sealed class AuditCheckpointEntity
{
   /// <summary>Unique checkpoint identifier.</summary>
   public Guid Id { get; set; }

   /// <summary>Owning scope type (or empty for global).</summary>
   public string ScopeType { get; set; } = string.Empty;

   /// <summary>Owning scope identifier.</summary>
   public string ScopeId { get; set; } = string.Empty;

   /// <summary>Highest sequence number covered by this checkpoint.</summary>
   public long UpToSequence { get; set; }

   /// <summary>Hexadecimal chain head hash at <see cref="UpToSequence"/>.</summary>
   public string HeadHash { get; set; } = string.Empty;

   /// <summary>UTC ticks when the checkpoint was signed.</summary>
   public long SignedAtUtcTicks { get; set; }

   /// <summary>Identifier of the signing key.</summary>
   public string KeyId { get; set; } = string.Empty;

   /// <summary>Name of the <see cref="AuditCheckpointAlgorithm"/> used to sign this checkpoint.</summary>
   public string Algorithm { get; set; } = string.Empty;

   /// <summary>Base64-encoded cryptographic signature.</summary>
   public string SignatureBase64 { get; set; } = string.Empty;

   /// <summary>Maps a domain <see cref="AuditCheckpoint"/> to a relational <see cref="AuditCheckpointEntity"/>.</summary>
   public static AuditCheckpointEntity FromCheckpoint(AuditCheckpoint checkpoint)
   {
      ArgumentNullException.ThrowIfNull(checkpoint);

      return new AuditCheckpointEntity
      {
         Id = checkpoint.Id.Value,
         ScopeType = checkpoint.Scope.ScopeType ?? string.Empty,
         ScopeId = checkpoint.Scope.ScopeId ?? AuditScopeKey.GlobalCanonicalValue,
         UpToSequence = checkpoint.UpToSequence.Value,
         HeadHash = checkpoint.HeadHash.Value,
         SignedAtUtcTicks = checkpoint.SignedAtUtc.UtcTicks,
         KeyId = checkpoint.KeyId,
         Algorithm = checkpoint.Algorithm.ToFastString(),
         SignatureBase64 = checkpoint.SignatureBase64
      };
   }

   /// <summary>Maps this relational entity back into an <see cref="AuditCheckpoint"/>.</summary>
   public AuditCheckpoint ToCheckpoint()
   {
      var scopeType = string.IsNullOrEmpty(ScopeType) ? null : ScopeType;
      var scopeId = scopeType is null && string.Equals(ScopeId, AuditScopeKey.GlobalCanonicalValue, StringComparison.Ordinal)
         ? null
         : ScopeId;
      var hash = AuditHash.TryParse(HeadHash, CultureInfo.InvariantCulture, out var parsedHash) ? parsedHash : AuditHash.Empty;
      var algorithm = AuditCheckpointAlgorithm.TryFastParseCase(Algorithm, out var parsedAlg)
         ? parsedAlg
         : AuditCheckpointAlgorithm.HmacSha256;

      return new AuditCheckpoint(
         new AuditCheckpointId(Id),
         new AuditScopeKey(scopeType, scopeId),
         new AuditSequenceNumber(UpToSequence),
         hash,
         new DateTimeOffset(SignedAtUtcTicks, TimeSpan.Zero),
         KeyId,
         algorithm,
         SignatureBase64);
   }
}
