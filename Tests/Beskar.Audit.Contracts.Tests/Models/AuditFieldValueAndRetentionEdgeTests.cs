using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Models;

public sealed class AuditFieldValueAndRetentionEdgeTests
{
   [Test]
   public async Task AuditFieldValueAsStringHandlesNullUndefinedEmptyMalformedAndNumber()
   {
      var nullVal = new AuditFieldValue("null", JsonValueKind.Null);
      var undefinedVal = new AuditFieldValue(string.Empty, JsonValueKind.Undefined);
      var emptyStringVal = new AuditFieldValue(string.Empty, JsonValueKind.String);
      var malformedStringVal = new AuditFieldValue("\"unterminated", JsonValueKind.String);
      var nonStringRawVal = new AuditFieldValue("123", JsonValueKind.String);
      var numberVal = new AuditFieldValue("42.5", JsonValueKind.Number);

      await Assert.That(nullVal.AsString()).IsNull();
      await Assert.That(undefinedVal.AsString()).IsNull();
      await Assert.That(undefinedVal.IsNull).IsTrue();
      await Assert.That(emptyStringVal.AsString()).IsNull();
      await Assert.That(malformedStringVal.AsString()).IsEqualTo("\"unterminated");
      await Assert.That(nonStringRawVal.AsString()).IsEqualTo("123");
      await Assert.That(numberVal.AsString()).IsEqualTo("42.5");
   }

   [Test]
   public async Task AuditFieldValueAsDoubleRejectsNaNInfinityAndNonNumbers()
   {
      var nanVal = new AuditFieldValue("NaN", JsonValueKind.Number);
      var posInfVal = new AuditFieldValue("Infinity", JsonValueKind.Number);
      var negInfVal = new AuditFieldValue("-Infinity", JsonValueKind.Number);
      var stringNum = new AuditFieldValue("3.14", JsonValueKind.String);

      await Assert.That(nanVal.AsDouble()).IsNull();
      await Assert.That(posInfVal.AsDouble()).IsNull();
      await Assert.That(negInfVal.AsDouble()).IsNull();
      await Assert.That(stringNum.AsDouble()).IsNull();
   }

   [Test]
   public async Task AuditFieldValueAsInt64RejectsDecimalsOverflowAndNonNumbers()
   {
      var decimalVal = new AuditFieldValue("3.14", JsonValueKind.Number);
      var overflowVal = new AuditFieldValue("999999999999999999999999999", JsonValueKind.Number);
      var stringVal = new AuditFieldValue("42", JsonValueKind.String);

      await Assert.That(decimalVal.AsInt64()).IsNull();
      await Assert.That(overflowVal.AsInt64()).IsNull();
      await Assert.That(stringVal.AsInt64()).IsNull();
   }

   [Test]
   public async Task RetentionPolicyExactBoundaryEqualityIsNotExpired()
   {
      var occurred = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
      var ttl = TimeSpan.FromDays(30);
      var policy = new AuditRetentionPolicy();
      policy.SeverityRetention[AuditSeverity.Info] = ttl;

      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(occurred),
         OccurredAtUtc = occurred,
         EventCode = "item.view",
         EventVersion = 1,
         Category = "items",
         Severity = AuditSeverity.Info
      };

      await Assert.That(policy.IsExpired(record, occurred + ttl)).IsFalse();
      await Assert.That(policy.IsExpired(record, occurred + ttl + TimeSpan.FromTicks(1))).IsTrue();
   }

   [Test]
   public async Task RetentionPolicyZeroOrNegativeTtlIsNeverExpired()
   {
      var occurred = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
      var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
      var policy = new AuditRetentionPolicy();
      policy.CategoryRetention["forever-zero"] = TimeSpan.Zero;
      policy.CategoryRetention["forever-neg"] = TimeSpan.FromDays(-1);

      var zeroRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(occurred),
         OccurredAtUtc = occurred,
         EventCode = "a.b",
         EventVersion = 1,
         Category = "forever-zero",
         Severity = AuditSeverity.Trace
      };

      var negRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(occurred),
         OccurredAtUtc = occurred,
         EventCode = "a.b",
         EventVersion = 1,
         Category = "forever-neg",
         Severity = AuditSeverity.Trace
      };

      await Assert.That(policy.IsExpired(zeroRecord, now)).IsFalse();
      await Assert.That(policy.IsExpired(negRecord, now)).IsFalse();
   }

   [Test]
   public async Task RetentionPolicyFallsBackToDefaultRetentionWhenUnmapped()
   {
      var policy = new AuditRetentionPolicy
      {
         DefaultRetention = TimeSpan.FromDays(14)
      };
      policy.SeverityRetention.Remove(AuditSeverity.Info);

      var resolved = policy.ResolveRetention(AuditSeverity.Info, "unknown");

      await Assert.That(resolved).IsEqualTo(TimeSpan.FromDays(14));
   }

   [Test]
   public async Task RetentionPolicyIsExpiredThrowsOnNullRecord()
   {
      var policy = new AuditRetentionPolicy();

      await Assert.That(() => policy.IsExpired(null!, DateTimeOffset.UtcNow)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task AuditQueryCloneWithScopeDefensivelyCopiesEventCodesAndPreservesCursor()
   {
      var timestamp = new DateTimeOffset(2026, 5, 1, 0, 0, 0, TimeSpan.Zero);
      var cursor = AuditCursor.From(timestamp, AuditRecordId.NewId(timestamp));
      List<string> codes = ["ev.1", "ev.2"];

      var query = new AuditQuery
      {
         EventCodes = codes,
         Cursor = cursor
      };

      var cloned = query.CloneWithScope("tenant", "t-1");
      codes.Add("ev.3");

      await Assert.That(cloned.Cursor).IsEqualTo(cursor);
      await Assert.That(cloned.EventCodes).IsNotNull();
      await Assert.That(cloned.EventCodes!.Count).IsEqualTo(2);
      await Assert.That(cloned.EventCodes[0]).IsEqualTo("ev.1");
      await Assert.That(cloned.EventCodes[1]).IsEqualTo("ev.2");
   }

   [Test]
   public async Task AuditStateSnapshotToJsonHandlesEmptyFieldsAndRejectsBlankRawJson()
   {
      var now = new DateTimeOffset(2026, 5, 1, 0, 0, 0, TimeSpan.Zero);

      var emptySnapshot = new AuditStateSnapshot(
         AuditScopeKey.Global,
         "target-1",
         now,
         AuditSequenceNumber.Genesis,
         null,
         0,
         false,
         null,
         new Dictionary<string, AuditFieldValue>());

      await Assert.That(emptySnapshot.ToJson()).IsEqualTo("{}");

      var blankFieldSnapshot = emptySnapshot with
      {
         Fields = new Dictionary<string, AuditFieldValue>
         {
            ["name"] = new AuditFieldValue("   ", JsonValueKind.String)
         }
      };

      await Assert.That(() => blankFieldSnapshot.ToJson()).Throws<JsonException>();
   }
}
