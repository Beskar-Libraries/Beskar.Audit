using System.Globalization;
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
         if (record.ScopeKey.Equals(scope))
         {
            records.Add(record);
         }
      }

      return VerifyRecords(records, hasher);
   }

   public static AuditChainVerificationResult VerifyRecords(
      List<AuditRecord> records,
      IAuditHasher? hasher)
   {
      var effectiveHasher = hasher ?? DefaultAuditHasher.Instance;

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
               string.Create(CultureInfo.InvariantCulture, $"Record {record.Id} is missing its computed hash."));
         }

         if (record.ScopeSequence != expectedSequence)
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.SequenceGap,
               string.Create(
                  CultureInfo.InvariantCulture,
                  $"Expected sequence {expectedSequence.Value}, found {record.ScopeSequence.Value}."));
         }

         if (record.PreviousHash.IsEmpty || !record.PreviousHash.Equals(expectedPrevious))
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.PreviousHashMismatch,
               string.Create(
                  CultureInfo.InvariantCulture,
                  $"PreviousHash mismatch at sequence {record.ScopeSequence.Value}."));
         }

         var recomputed = effectiveHasher.ComputeRecordHash(record, record.ScopeSequence, record.PreviousHash);

         if (!recomputed.Equals(record.Hash))
         {
            return AuditChainVerificationResult.Failed(
               verifiedCount,
               lastSequence,
               lastHash,
               record.Id,
               AuditChainFailureReason.HashMismatch,
               string.Create(
                  CultureInfo.InvariantCulture,
                  $"Tampering detected at sequence {record.ScopeSequence.Value}: digest mismatch."));
         }

         verifiedCount++;
         lastSequence = record.ScopeSequence;
         lastHash = record.Hash;
         expectedPrevious = record.Hash;
         expectedSequence = record.ScopeSequence.Next();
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
