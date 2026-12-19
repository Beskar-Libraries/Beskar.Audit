using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Contracts.Tests.Helpers;

namespace Beskar.Audit.Contracts.Tests.Models;

public sealed class AuditRecordEdgeTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);

   [Test]
   public async Task PayloadUtf8SlicesNonZeroOffsetAndSubsetLengthCleanly()
   {
      var backing = Encoding.UTF8.GetBytes("PREFIX{\"ok\":true}SUFFIX");
      var slice = new ReadOnlyMemory<byte>(backing, 6, 11);

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "slice.test",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         PayloadUtf8 = slice
      };

      backing.AsSpan().Fill((byte)'X');

      await Assert.That(record.PayloadJson).IsEqualTo("{\"ok\":true}");
      await Assert.That(Encoding.UTF8.GetString(record.PayloadUtf8.Span)).IsEqualTo("{\"ok\":true}");
   }

   [Test]
   public async Task ExtraUtf8SlicesNonZeroOffsetAndSubsetLengthCleanly()
   {
      var backing = Encoding.UTF8.GetBytes("0000{\"k\":\"v\"}9999");
      var slice = new ReadOnlyMemory<byte>(backing, 4, 9);

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "slice.extra",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ExtraUtf8 = slice
      };

      backing.AsSpan().Fill((byte)'Z');

      await Assert.That(record.ExtraJson).IsEqualTo("{\"k\":\"v\"}");
      await Assert.That(Encoding.UTF8.GetString(record.ExtraUtf8.Span)).IsEqualTo("{\"k\":\"v\"}");
   }

   [Test]
   public async Task TryGetExtraStringDecodesEscapedStrings()
   {
      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "extra.escaped",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ExtraJson = "{\"msg\":\"line1\\n\\\"quoted\\\"\\u0021\"}"
      };

      await Assert.That(record.TryGetExtraString("msg", out var value)).IsTrue();
      await Assert.That(value).IsEqualTo("line1\n\"quoted\"!");
   }

   [Test]
   public async Task TryGetExtraStringReturnsFalseForNonObjectRoots()
   {
      var arrayRoot = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "extra.arr",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ExtraJson = "[1,2,3]"
      };

      var scalarRoot = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "extra.scalar",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ExtraJson = "\"plain\""
      };

      await Assert.That(arrayRoot.TryGetExtraString("0", out _)).IsFalse();
      await Assert.That(scalarRoot.TryGetExtraString("plain", out _)).IsFalse();
   }

   [Test]
   public async Task WithChainStampPreservesEveryFieldWithoutMutatingOriginal()
   {
      var opId = AuditOperationId.NewId(BaseTime);
      var original = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "order.shipped",
         EventVersion = 3,
         Category = "orders",
         Severity = AuditSeverity.Notice,
         ScopeType = "tenant",
         ScopeId = "t-9",
         ActorId = "actor-9",
         TargetId = "target-9",
         SubjectId = "subject-9",
         Message = "Shipped",
         PayloadJson = "{\"carrier\":\"DHL\"}",
         ExtraJson = "{\"region\":\"EU\"}",
         TraceId = "trace-9",
         CorrelationId = "corr-9",
         OperationId = opId,
         ClientIp = "198.51.100.9",
         UserAgent = "Agent/9"
      };

      var digest = DefaultAuditHasher.Instance.ComputeRecordHash(original, new AuditSequenceNumber(5), AuditHash.Genesis);
      var stamped = original.WithChainStamp(new AuditSequenceNumber(5), AuditHash.Genesis, digest);

      await Assert.That(original.ScopeSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(original.Hash.IsEmpty).IsTrue();

      await Assert.That(stamped.Id).IsEqualTo(original.Id);
      await Assert.That(stamped.OccurredAtUtc).IsEqualTo(original.OccurredAtUtc);
      await Assert.That(stamped.EventCode).IsEqualTo(original.EventCode);
      await Assert.That(stamped.EventVersion).IsEqualTo(original.EventVersion);
      await Assert.That(stamped.Category).IsEqualTo(original.Category);
      await Assert.That(stamped.Severity).IsEqualTo(original.Severity);
      await Assert.That(stamped.ScopeType).IsEqualTo(original.ScopeType);
      await Assert.That(stamped.ScopeId).IsEqualTo(original.ScopeId);
      await Assert.That(stamped.ActorId).IsEqualTo(original.ActorId);
      await Assert.That(stamped.TargetId).IsEqualTo(original.TargetId);
      await Assert.That(stamped.SubjectId).IsEqualTo(original.SubjectId);
      await Assert.That(stamped.Message).IsEqualTo(original.Message);
      await Assert.That(stamped.PayloadJson).IsEqualTo(original.PayloadJson);
      await Assert.That(stamped.ExtraJson).IsEqualTo(original.ExtraJson);
      await Assert.That(stamped.TraceId).IsEqualTo(original.TraceId);
      await Assert.That(stamped.CorrelationId).IsEqualTo(original.CorrelationId);
      await Assert.That(stamped.OperationId).IsEqualTo(original.OperationId);
      await Assert.That(stamped.ClientIp).IsEqualTo(original.ClientIp);
      await Assert.That(stamped.UserAgent).IsEqualTo(original.UserAgent);
      await Assert.That(stamped.ScopeSequence).IsEqualTo(new AuditSequenceNumber(5));
      await Assert.That(stamped.PreviousHash).IsEqualTo(AuditHash.Genesis);
      await Assert.That(stamped.Hash).IsEqualTo(digest);
   }

   [Test]
   public async Task TryReadPayloadReturnsFalseWhenEventCodeDoesNotMatch()
   {
      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "other.event",
         EventVersion = 2,
         Category = "contract",
         Severity = AuditSeverity.Info,
         PayloadJson = "{\"secret\":\"abc\"}"
      };

      var ok = record.TryReadPayload<ContractSampleAuditEvent>(out var parsed);

      await Assert.That(ok).IsFalse();
      await Assert.That(parsed).IsNull();
   }

   [Test]
   public async Task TryReadPayloadSkipsUpcasterWhenRecordVersionMatchesOrExceedsEventVersion()
   {
      var upcaster = new ContractSimpleUpcasterPipeline((_, _, _, bytes) => bytes);
      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = ContractSampleAuditEvent.EventCode,
         EventVersion = ContractSampleAuditEvent.EventVersion,
         Category = "contract",
         Severity = AuditSeverity.Info,
         PayloadJson = "{\"secret\":\"direct\"}"
      };

      var ok = record.TryReadPayload<ContractSampleAuditEvent>(out var parsed, upcasters: upcaster);

      await Assert.That(ok).IsTrue();
      await Assert.That(parsed.Secret).IsEqualTo("direct");
      await Assert.That(upcaster.UpcastCalls).IsEqualTo(0);
   }

   [Test]
   public async Task TryReadPayloadInvokesUpcasterWhenRecordVersionIsOlder()
   {
      var upcaster = new ContractSimpleUpcasterPipeline((_, from, target, _) =>
      {
         return Encoding.UTF8.GetBytes($"{{\"secret\":\"v{from}-to-v{target}\"}}");
      });

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = ContractSampleAuditEvent.EventCode,
         EventVersion = 1,
         Category = "contract",
         Severity = AuditSeverity.Info,
         PayloadJson = "{\"legacy\":\"old\"}"
      };

      var ok = record.TryReadPayload<ContractSampleAuditEvent>(out var parsed, upcasters: upcaster);

      await Assert.That(ok).IsTrue();
      await Assert.That(parsed.Secret).IsEqualTo("v1-to-v2");
      await Assert.That(upcaster.UpcastCalls).IsEqualTo(1);
   }

   [Test]
   public async Task TryReadPayloadPassesPersonalDataProtectorToDeserializer()
   {
      var protector = new ContractRecordingProtector();
      var protectedSecret = protector.Protect("subject-1", nameof(ContractSampleAuditEvent.Secret), "top-secret");

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = ContractSampleAuditEvent.EventCode,
         EventVersion = ContractSampleAuditEvent.EventVersion,
         Category = "contract",
         Severity = AuditSeverity.Info,
         PayloadJson = $"{{\"secret\":\"{protectedSecret}\"}}"
      };

      var ok = record.TryReadPayload<ContractSampleAuditEvent>(out var parsed, protector: protector);

      await Assert.That(ok).IsTrue();
      await Assert.That(parsed.Secret).IsEqualTo("top-secret");
      await Assert.That(protector.UnprotectCalls).IsEqualTo(1);
   }
}
