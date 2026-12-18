using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Models;

public sealed class AuditModelsEdgeTests
{
   [Test]
   public async Task StateSnapshotToJsonRejectsMalformedRawJsonValues()
   {
      var now = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);
      var snapshot = new AuditStateSnapshot(
         new AuditScopeKey("guild", "g-1"),
         "target-1",
         now,
         AuditSequenceNumber.First,
         AuditRecordId.NewId(now),
         1,
         false,
         null,
         new Dictionary<string, AuditFieldValue>
         {
            ["count"] = new AuditFieldValue("1,\"injected\":true", JsonValueKind.Number)
         });

      await Assert.That(() => snapshot.ToJson()).Throws<JsonException>();
   }

   [Test]
   public async Task CloneWithScopeRejectsEmptyOrWhitespaceScopeId()
   {
      var query = new AuditQuery
      {
         ScopeType = "tenant",
         ScopeId = "t-original"
      };

      await Assert.That(() => query.CloneWithScope("tenant", string.Empty)).Throws<ArgumentException>();
      await Assert.That(() => query.CloneWithScope("tenant", "   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task TryGetExtraStringReturnsFalseForMalformedJsonAndComplexValues()
   {
      var now = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);

      var malformedRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(now),
         OccurredAtUtc = now,
         EventCode = "test.malformed",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ExtraJson = "{corrupt"
      };

      var complexRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(now),
         OccurredAtUtc = now,
         EventCode = "test.complex",
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         ExtraJson = """{"nested":{"a":1},"list":[1,2]}"""
      };

      await Assert.That(malformedRecord.TryGetExtraString("k", out _)).IsFalse();
      await Assert.That(complexRecord.TryGetExtraString("nested", out _)).IsFalse();
      await Assert.That(complexRecord.TryGetExtraString("list", out _)).IsFalse();
   }

   [Test]
   public async Task AuditCursorRejectsOutOfRangeTicksInConstructor()
   {
      var id = AuditRecordId.NewId(new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero));

      await Assert.That(() => new AuditCursor(-1, id)).Throws<ArgumentOutOfRangeException>();
   }
}
