using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Sinks.Internal;

internal static class AuditSinkChainVerifier
{
   public static async ValueTask<AuditChainVerificationResult> VerifyScopeAsync(
      IAuditReader reader,
      AuditScopeKey scope,
      IAuditHasher? hasher,
      CancellationToken ct = default)
   {
      var query = new AuditQuery
      {
         ScopeType = scope.ScopeType,
         ScopeId = scope.ScopeId,
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      };

      var records = new List<AuditRecord>();

      await foreach (var record in reader.QueryAsync(query, ct).ConfigureAwait(false))
      {
         records.Add(record);
      }

      records.Sort(CompareChainOrder);

      var expectedSequence = AuditSequenceNumber.First;
      var expectedPrevious = AuditHash.Genesis;
      var lastSequence = AuditSequenceNumber.Genesis;
      var lastHash = AuditHash.Empty;
      var verifiedCount = 0;

      for (var i = 0; i < records.Count; i++)
      {
         var record = records[i];
         if (record.Hash.IsEmpty)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.MissingHash,
               $"Record {record.Id} is missing its computed hash.");
         }

         if (!record.ScopeSequence.IsGenesis && record.ScopeSequence != expectedSequence)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.SequenceGap,
               $"Expected sequence {expectedSequence.Value}, found {record.ScopeSequence.Value}.");
         }

         var effectiveSequence = record.ScopeSequence.IsGenesis ? expectedSequence : record.ScopeSequence;
         var actualPrevious = record.PreviousHash.IsEmpty ? AuditHash.Genesis : record.PreviousHash;

         if (!actualPrevious.Equals(expectedPrevious))
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.PreviousHashMismatch,
               $"PreviousHash mismatch at sequence {effectiveSequence.Value}.");
         }

         if (hasher is not null)
         {
            var recomputed = hasher.ComputeRecordHash(record, effectiveSequence, actualPrevious);

            if (!recomputed.Equals(record.Hash))
            {
               return AuditChainVerificationResult.Failed(
                  verifiedCount,
                  lastSequence,
                  lastHash,
                  record.Id,
                  AuditChainFailureReason.HashMismatch,
                  $"Tampering detected at sequence {effectiveSequence.Value}: digest mismatch.");
            }
         }

         verifiedCount++;
         lastSequence = effectiveSequence;
         lastHash = record.Hash;
         expectedPrevious = record.Hash;
         expectedSequence = effectiveSequence.Next();
      }

      return AuditChainVerificationResult.Valid(verifiedCount, lastSequence, lastHash);
   }

   private static int CompareChainOrder(AuditRecord left, AuditRecord right)
   {
      var sequenceComparison = left.ScopeSequence.Value.CompareTo(right.ScopeSequence.Value);

      if (sequenceComparison != 0)
      {
         return sequenceComparison;
      }

      return AuditQueryMatcher.CompareAscending(left, right);
   }
}
