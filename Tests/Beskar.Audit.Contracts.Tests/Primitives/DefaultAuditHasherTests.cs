using System.Buffers;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class DefaultAuditHasherTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
   private static readonly AuditRecordId BaseId = new(new Guid("10000000-2000-3000-4000-500000000001"));
   private static readonly AuditOperationId BaseOperationId = new(new Guid("aaaa0000-bbbb-cccc-dddd-eeee00000001"));

   private static AuditRecord CreateBaseRecord(
      AuditRecordId? id = null,
      DateTimeOffset? occurredAtUtc = null,
      string eventCode = "order.updated",
      int eventVersion = 1,
      string category = "orders",
      AuditSeverity severity = AuditSeverity.Info,
      string? scopeType = "tenant",
      string? scopeId = "t-1",
      string? actorId = "actor-1",
      string? targetId = "target-1",
      string? subjectId = "subject-1",
      string? message = "Order updated",
      byte[]? payloadUtf8 = null,
      byte[]? extraUtf8 = null,
      string? traceId = "trace-1",
      string? correlationId = "corr-1",
      AuditOperationId? operationId = null,
      bool omitOperationId = false,
      string? clientIp = "192.0.2.10",
      string? userAgent = "BeskarClient/1.0")
   {
      return new AuditRecord
      {
         Id = id ?? BaseId,
         OccurredAtUtc = occurredAtUtc ?? BaseTime,
         EventCode = eventCode,
         EventVersion = eventVersion,
         Category = category,
         Severity = severity,
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = actorId,
         TargetId = targetId,
         SubjectId = subjectId,
         Message = message,
         PayloadUtf8 = payloadUtf8 ?? "{\"amount\":10}"u8.ToArray(),
         ExtraUtf8 = extraUtf8 ?? "{\"source\":\"api\"}"u8.ToArray(),
         TraceId = traceId,
         CorrelationId = correlationId,
         OperationId = omitOperationId ? null : operationId ?? BaseOperationId,
         ClientIp = clientIp,
         UserAgent = userAgent
      };
   }

   [Test]
   public async Task TamperingIdChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(id: new AuditRecordId(new Guid("10000000-2000-3000-4000-500000000002")));

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingOccurredAtUtcChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(occurredAtUtc: BaseTime.AddTicks(1));

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingEventCodeChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(eventCode: "order.deleted");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingEventVersionChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(eventVersion: 2);

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingCategoryChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(category: "billing");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingSeverityChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(severity: AuditSeverity.Security);

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingScopeTypeChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(scopeType: "guild");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingScopeIdChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(scopeId: "t-2");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingActorIdChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(actorId: "actor-2");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingTargetIdChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(targetId: "target-2");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingSubjectIdChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(subjectId: "subject-2");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingPayloadUtf8ChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(payloadUtf8: "{\"amount\":11}"u8.ToArray());

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingExtraUtf8ChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(extraUtf8: "{\"source\":\"cli\"}"u8.ToArray());

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingTraceIdChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(traceId: "trace-2");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingCorrelationIdChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(correlationId: "corr-2");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingOperationIdNullVsGuidAndDifferentGuidChangesHash()
   {
      var withOp = CreateBaseRecord();
      var withoutOp = CreateBaseRecord(omitOperationId: true);
      var differentOp = CreateBaseRecord(operationId: new AuditOperationId(new Guid("aaaa0000-bbbb-cccc-dddd-eeee00000002")));

      var hWith = DefaultAuditHasher.Instance.ComputeRecordHash(withOp, AuditSequenceNumber.First, AuditHash.Genesis);
      var hWithout = DefaultAuditHasher.Instance.ComputeRecordHash(withoutOp, AuditSequenceNumber.First, AuditHash.Genesis);
      var hDifferent = DefaultAuditHasher.Instance.ComputeRecordHash(differentOp, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(hWith).IsNotEqualTo(hWithout);
      await Assert.That(hWith).IsNotEqualTo(hDifferent);
      await Assert.That(hWithout).IsNotEqualTo(hDifferent);
   }

   [Test]
   public async Task TamperingClientIpChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(clientIp: "192.0.2.11");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingUserAgentChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(userAgent: "BeskarClient/2.0");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingMessageChangesHash()
   {
      var baseline = CreateBaseRecord();
      var mutated = CreateBaseRecord(message: "Order updated!");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(mutated, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingScopeSequenceChangesHash()
   {
      var baseline = CreateBaseRecord();

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, new AuditSequenceNumber(1), AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, new AuditSequenceNumber(2), AuditHash.Genesis);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task TamperingPreviousHashChangesHash()
   {
      var baseline = CreateBaseRecord();
      var nonGenesisPrevious = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, AuditSequenceNumber.First, AuditHash.Genesis);

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, new AuditSequenceNumber(2), AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(baseline, new AuditSequenceNumber(2), nonGenesisPrevious);

      await Assert.That(h2).IsNotEqualTo(h1);
   }

   [Test]
   public async Task CanonicalLengthPrefixPreventsAdjacentFieldSplicing()
   {
      var actorTargetLeft = CreateBaseRecord(actorId: "ab", targetId: "c");
      var actorTargetRight = CreateBaseRecord(actorId: "a", targetId: "bc");

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(actorTargetLeft, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(actorTargetRight, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h1).IsNotEqualTo(h2);

      var scopeLeft = CreateBaseRecord(scopeType: "ab", scopeId: "c");
      var scopeRight = CreateBaseRecord(scopeType: "a", scopeId: "bc");

      var h3 = DefaultAuditHasher.Instance.ComputeRecordHash(scopeLeft, AuditSequenceNumber.First, AuditHash.Genesis);
      var h4 = DefaultAuditHasher.Instance.ComputeRecordHash(scopeRight, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h3).IsNotEqualTo(h4);
   }

   [Test]
   public async Task CanonicalEncodingDistinguishesNullFromEmptyString()
   {
      var nullActor = CreateBaseRecord(actorId: null);
      var emptyActor = CreateBaseRecord(actorId: string.Empty);

      var h1 = DefaultAuditHasher.Instance.ComputeRecordHash(nullActor, AuditSequenceNumber.First, AuditHash.Genesis);
      var h2 = DefaultAuditHasher.Instance.ComputeRecordHash(emptyActor, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h1).IsNotEqualTo(h2);

      var nullMessage = CreateBaseRecord(message: null);
      var emptyMessage = CreateBaseRecord(message: string.Empty);

      var h3 = DefaultAuditHasher.Instance.ComputeRecordHash(nullMessage, AuditSequenceNumber.First, AuditHash.Genesis);
      var h4 = DefaultAuditHasher.Instance.ComputeRecordHash(emptyMessage, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(h3).IsNotEqualTo(h4);
   }

   [Test]
   public async Task EmptyPreviousHashDefaultsToGenesis()
   {
      var record = CreateBaseRecord();

      var withEmpty = DefaultAuditHasher.Instance.ComputeRecordHash(record, AuditSequenceNumber.First, AuditHash.Empty);
      var withGenesis = DefaultAuditHasher.Instance.ComputeRecordHash(record, AuditSequenceNumber.First, AuditHash.Genesis);

      await Assert.That(withEmpty).IsEqualTo(withGenesis);
   }

   [Test]
   public async Task ComputeRecordHashThrowsOnNullRecord()
   {
      await Assert.That(() => DefaultAuditHasher.Instance.ComputeRecordHash(null!, AuditSequenceNumber.First, AuditHash.Genesis))
         .Throws<ArgumentNullException>();
   }

   [Test]
   public async Task VerifyRecordHashReturnsTrueForValidStampedRecord()
   {
      var record = CreateBaseRecord();
      var digest = DefaultAuditHasher.Instance.ComputeRecordHash(record, AuditSequenceNumber.First, AuditHash.Genesis);
      var stamped = record.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, digest);

      await Assert.That(DefaultAuditHasher.Instance.VerifyRecordHash(stamped)).IsTrue();
   }

   [Test]
   public async Task VerifyRecordHashReturnsFalseWhenHashIsEmpty()
   {
      var record = CreateBaseRecord().WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, AuditHash.Empty);

      await Assert.That(DefaultAuditHasher.Instance.VerifyRecordHash(record)).IsFalse();
   }

   [Test]
   public async Task VerifyRecordHashReturnsFalseWhenSequenceIsLessThanOne()
   {
      var record = CreateBaseRecord();
      var digest = DefaultAuditHasher.Instance.ComputeRecordHash(record, AuditSequenceNumber.Genesis, AuditHash.Genesis);
      var zeroSeq = record.WithChainStamp(AuditSequenceNumber.Genesis, AuditHash.Genesis, digest);

      await Assert.That(DefaultAuditHasher.Instance.VerifyRecordHash(zeroSeq)).IsFalse();
   }

   [Test]
   public async Task VerifyRecordHashReturnsFalseWhenPreviousHashIsEmpty()
   {
      var record = CreateBaseRecord();
      var digest = DefaultAuditHasher.Instance.ComputeRecordHash(record, AuditSequenceNumber.First, AuditHash.Empty);
      var missingPrev = record.WithChainStamp(AuditSequenceNumber.First, AuditHash.Empty, digest);

      await Assert.That(DefaultAuditHasher.Instance.VerifyRecordHash(missingPrev)).IsFalse();
   }

   [Test]
   public async Task VerifyRecordHashThrowsOnNullRecord()
   {
      await Assert.That(() => DefaultAuditHasher.Instance.VerifyRecordHash(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task WriteCheckpointPayloadThrowsOnNullWriter()
   {
      await Assert.That(() => DefaultAuditHasher.Instance.WriteCheckpointPayload(
            null!,
            new AuditScopeKey("tenant", "t-1"),
            AuditSequenceNumber.First,
            AuditHash.Genesis,
            BaseTime))
         .Throws<ArgumentNullException>();
   }

   [Test]
   public async Task WriteCheckpointPayloadChangesOnEveryFieldAndPreventsScopeSplicing()
   {
      var head = DefaultAuditHasher.Instance.ComputeRecordHash(CreateBaseRecord(), AuditSequenceNumber.First, AuditHash.Genesis);

      byte[] Encode(AuditScopeKey scope, AuditSequenceNumber seq, AuditHash hash, DateTimeOffset time)
      {
         var buffer = new ArrayBufferWriter<byte>();
         DefaultAuditHasher.Instance.WriteCheckpointPayload(buffer, scope, seq, hash, time);
         return buffer.WrittenSpan.ToArray();
      }

      var baseline = Encode(new AuditScopeKey("ab", "c"), AuditSequenceNumber.First, head, BaseTime);
      var spliced = Encode(new AuditScopeKey("a", "bc"), AuditSequenceNumber.First, head, BaseTime);
      var diffSeq = Encode(new AuditScopeKey("ab", "c"), new AuditSequenceNumber(2), head, BaseTime);
      var diffHash = Encode(new AuditScopeKey("ab", "c"), AuditSequenceNumber.First, AuditHash.Genesis, BaseTime);
      var diffTime = Encode(new AuditScopeKey("ab", "c"), AuditSequenceNumber.First, head, BaseTime.AddSeconds(1));

      await Assert.That(baseline.SequenceEqual(spliced)).IsFalse();
      await Assert.That(baseline.SequenceEqual(diffSeq)).IsFalse();
      await Assert.That(baseline.SequenceEqual(diffHash)).IsFalse();
      await Assert.That(baseline.SequenceEqual(diffTime)).IsFalse();
   }
}
