using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Structured outcome produced when verifying a scope's tamper-evident audit hash chain.
/// </summary>
public readonly record struct AuditChainVerificationResult(
   bool IsValid,
   int VerifiedCount,
   AuditSequenceNumber LastVerifiedSequence,
   AuditHash HeadHash,
   AuditRecordId? FirstInvalidRecordId = null,
   AuditChainFailureReason FailureReason = AuditChainFailureReason.None,
   string? FailureDetail = null)
{
   /// <summary>Creates a valid chain verification result.</summary>
   public static AuditChainVerificationResult Valid(
      int verifiedCount,
      AuditSequenceNumber lastVerifiedSequence,
      AuditHash headHash)
      => new(true, verifiedCount, lastVerifiedSequence, headHash);

   /// <summary>Creates a failed chain verification result identifying the first compromised record.</summary>
   public static AuditChainVerificationResult Failed(
      int verifiedCount,
      AuditSequenceNumber lastVerifiedSequence,
      AuditHash headHash,
      AuditRecordId? firstInvalidRecordId,
      AuditChainFailureReason failureReason,
      string? failureDetail = null)
      => new(false, verifiedCount, lastVerifiedSequence, headHash, firstInvalidRecordId, failureReason, failureDetail);
}
