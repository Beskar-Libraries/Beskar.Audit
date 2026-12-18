using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Contracts.Tests.Helpers;

namespace Beskar.Audit.Contracts.Tests.Interfaces;

public sealed class DefaultInterfaceAndIdTests
{
   [Test]
   public async Task DefaultWriteBatchAsyncAndTypedIdsAndMetadataWorkCleanly()
   {
      var t0 = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      IAuditSink sink = new SingleWriteOnlySink();

      var r1 = new AuditRecord
      {
         Id = AuditRecordId.NewId(t0),
         OccurredAtUtc = t0,
         EventCode = "ev.1",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         PayloadUtf8 = ReadOnlyMemory<byte>.Empty,
         ExtraJson = """{"nested":{"a":1},"arr":[1,2],"flag":true,"count":42,"label":"ok"}"""
      };

      var r2 = new AuditRecord
      {
         Id = AuditRecordId.NewId(t0.AddSeconds(1)),
         OccurredAtUtc = t0.AddSeconds(1),
         EventCode = "ev.2",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         PayloadJson = ""
      };

      await sink.WriteBatchAsync([r1, r2]);
      await Assert.That(((SingleWriteOnlySink)sink).Received.Count).IsEqualTo(2);
      await Assert.That(r1.PayloadJson).IsEqualTo("{}");
      await Assert.That(r2.PayloadJson).IsEqualTo("");
      await Assert.That(r2.PayloadUtf8.Span.SequenceEqual("{}"u8)).IsTrue();
      await Assert.That(r1.TryGetExtraString("count", out var countText)).IsTrue();
      await Assert.That(countText).IsEqualTo("42");
      await Assert.That(r1.TryGetExtraString("flag", out var flagText)).IsTrue();
      await Assert.That(flagText).IsEqualTo("true");
      await Assert.That(r1.TryGetExtraString("label", out var labelText)).IsTrue();
      await Assert.That(labelText).IsEqualTo("ok");
      await Assert.That(r1.TryGetExtraString("missing", out _)).IsFalse();
      await Assert.That(r2.TryGetExtraString("anything", out _)).IsFalse();

      var cpId = AuditCheckpointId.NewId();
      var cpIdAt = AuditCheckpointId.NewId(t0);
      var alertId = AuditAlertId.NewId();
      var alertIdAt = AuditAlertId.NewId(t0);
      var opId = AuditOperationId.NewId();
      var opIdAt = AuditOperationId.NewId(t0);

      await Assert.That(cpId.Value).IsNotEqualTo(Guid.Empty);
      await Assert.That(cpIdAt.Value).IsNotEqualTo(Guid.Empty);
      await Assert.That(alertId.Value).IsNotEqualTo(Guid.Empty);
      await Assert.That(alertIdAt.Value).IsNotEqualTo(Guid.Empty);
      await Assert.That(opId.Value).IsNotEqualTo(Guid.Empty);
      await Assert.That(opIdAt.Value).IsNotEqualTo(Guid.Empty);

      var metadata = new AuditEventMetadata("guild", "g-1", "u-1", "t-1", "sub-1");
      await Assert.That(metadata.ScopeType).IsEqualTo("guild");
      await Assert.That(metadata.SubjectId).IsEqualTo("sub-1");
   }
}
