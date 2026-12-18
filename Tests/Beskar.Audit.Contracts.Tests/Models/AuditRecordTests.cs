using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Models;

public sealed class AuditRecordTests
{
   [Test]
   public async Task PayloadAndExtraMaterializeLazilyAcrossUtf8AndString()
   {
      var timestamp = new DateTimeOffset(2026, 4, 1, 10, 0, 0, TimeSpan.Zero);

      var fromUtf8 = new AuditRecord
      {
         Id = AuditRecordId.NewId(timestamp),
         OccurredAtUtc = timestamp,
         EventCode = "guild.created",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "77",
         PayloadUtf8 = "{\"name\":\"Beskar\"}"u8.ToArray(),
         ExtraUtf8 = "{\"reason\":\"launch\"}"u8.ToArray()
      };

      await Assert.That(fromUtf8.ScopeKey).IsEqualTo(new AuditScopeKey("guild", "77"));
      await Assert.That(fromUtf8.PayloadJson).IsEqualTo("{\"name\":\"Beskar\"}");
      await Assert.That(fromUtf8.ExtraJson).IsEqualTo("{\"reason\":\"launch\"}");

      var fromString = new AuditRecord
      {
         Id = AuditRecordId.NewId(timestamp),
         OccurredAtUtc = timestamp,
         EventCode = "guild.updated",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Notice,
         PayloadJson = "{\"tier\":2}",
         ExtraJson = "{\"note\":\"upgrade\"}"
      };

      await Assert.That(Encoding.UTF8.GetString(fromString.PayloadUtf8.Span)).IsEqualTo("{\"tier\":2}");
      await Assert.That(Encoding.UTF8.GetString(fromString.ExtraUtf8.Span)).IsEqualTo("{\"note\":\"upgrade\"}");

      var empty = new AuditRecord
      {
         Id = AuditRecordId.NewId(timestamp),
         OccurredAtUtc = timestamp,
         EventCode = "ping",
         EventVersion = 1,
         Category = "sys",
         Severity = AuditSeverity.Trace
      };

      await Assert.That(empty.PayloadJson).IsEqualTo("{}");
      await Assert.That(empty.ExtraJson).IsNull();
      await Assert.That(empty.ExtraUtf8.IsEmpty).IsTrue();
   }

   [Test]
   public async Task TryGetExtraStringExtractsAllScalarTypesAndSkipsContainers()
   {
      var timestamp = new DateTimeOffset(2026, 4, 1, 10, 0, 0, TimeSpan.Zero);

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(timestamp),
         OccurredAtUtc = timestamp,
         EventCode = "test.extra",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ExtraJson = "{\"nested\":{\"inner\":\"x\"},\"arr\":[1,2],\"text\":\"abc\",\"num\":42,\"t\":true,\"f\":false,\"n\":null}"
      };

      await Assert.That(record.TryGetExtraString("text", out var textVal)).IsTrue();
      await Assert.That(textVal).IsEqualTo("abc");

      await Assert.That(record.TryGetExtraString("num", out var numVal)).IsTrue();
      await Assert.That(numVal).IsEqualTo("42");

      await Assert.That(record.TryGetExtraString("t", out var trueVal)).IsTrue();
      await Assert.That(trueVal).IsEqualTo("true");

      await Assert.That(record.TryGetExtraString("f", out var falseVal)).IsTrue();
      await Assert.That(falseVal).IsEqualTo("false");

      await Assert.That(record.TryGetExtraString("n", out var nullVal)).IsTrue();
      await Assert.That(nullVal).IsNull();

      await Assert.That(record.TryGetExtraString("missing", out _)).IsFalse();
      await Assert.That(record.TryGetExtraString("inner", out _)).IsFalse();

      var stamped = record.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, AuditHash.FromBytes(new byte[32]));

      await Assert.That(stamped.ScopeSequence).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(stamped.PreviousHash).IsEqualTo(AuditHash.Genesis);
      await Assert.That(stamped.Hash.IsEmpty).IsFalse();
   }
}
