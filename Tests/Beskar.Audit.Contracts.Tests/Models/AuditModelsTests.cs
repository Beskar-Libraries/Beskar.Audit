using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Models;

public sealed class AuditModelsTests
{
   [Test]
   public async Task AuditQueryCloneWithScopeOverridesOnlyScopeAndPreservesFilters()
   {
      var opId = AuditOperationId.NewId();
      var from = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
      var to = from.AddHours(2);

      var original = new AuditQuery
      {
         ScopeType = "other",
         ScopeId = "999",
         ActorId = "u1",
         TargetId = "t1",
         SubjectId = "s1",
         Category = "guild",
         EventCodes = ["a", "b"],
         MinSeverity = AuditSeverity.Warning,
         FromUtc = from,
         ToUtc = to,
         OperationId = opId,
         SearchText = "ban",
         SortDirection = AuditSortDirection.Ascending,
         Offset = 5,
         Limit = 25
      };

      var cloned = original.CloneWithScope("guild", "42");

      await Assert.That(cloned.ScopeType).IsEqualTo("guild");
      await Assert.That(cloned.ScopeId).IsEqualTo("42");
      await Assert.That(cloned.ActorId).IsEqualTo("u1");
      await Assert.That(cloned.TargetId).IsEqualTo("t1");
      await Assert.That(cloned.SubjectId).IsEqualTo("s1");
      await Assert.That(cloned.Category).IsEqualTo("guild");
      await Assert.That(cloned.OperationId).IsEqualTo(opId);
      await Assert.That(cloned.SearchText).IsEqualTo("ban");
      await Assert.That(cloned.SortDirection).IsEqualTo(AuditSortDirection.Ascending);
      await Assert.That(cloned.Offset).IsEqualTo(5);
      await Assert.That(cloned.Limit).IsEqualTo(25);
   }

   [Test]
   public async Task RetentionPolicyAppliesPrecedenceAndLegalHolds()
   {
      var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
      var heldScope = new AuditScopeKey("guild", "held");
      var policy = new AuditRetentionPolicy
      {
         DefaultRetention = TimeSpan.FromDays(90)
      };

      policy.CategoryRetention["billing"] = TimeSpan.FromDays(3650);
      policy.PlaceLegalHold(heldScope);

      await Assert.That(policy.IsUnderLegalHold(heldScope)).IsTrue();
      await Assert.That(policy.ResolveRetention(AuditSeverity.Trace, "billing")).IsEqualTo(TimeSpan.FromDays(3650));
      await Assert.That(policy.ResolveRetention(AuditSeverity.Trace, "BILLING")).IsEqualTo(TimeSpan.FromDays(3650));
      await Assert.That(policy.ResolveRetention(AuditSeverity.Trace, "general")).IsEqualTo(TimeSpan.FromDays(30));

      var oldHeld = new AuditRecord
      {
         Id = AuditRecordId.NewId(now.AddYears(-10)),
         OccurredAtUtc = now.AddYears(-10),
         EventCode = "guild.trace",
         EventVersion = 1,
         Category = "general",
         Severity = AuditSeverity.Trace,
         ScopeType = "guild",
         ScopeId = "held"
      };

      var oldNormal = new AuditRecord
      {
         Id = AuditRecordId.NewId(now.AddDays(-45)),
         OccurredAtUtc = now.AddDays(-45),
         EventCode = "guild.trace",
         EventVersion = 1,
         Category = "general",
         Severity = AuditSeverity.Trace,
         ScopeType = "guild",
         ScopeId = "open"
      };

      await Assert.That(policy.IsExpired(oldHeld, now)).IsFalse();
      await Assert.That(policy.IsExpired(oldNormal, now)).IsTrue();

      policy.ReleaseLegalHold(heldScope);
      await Assert.That(policy.IsExpired(oldHeld, now)).IsTrue();
   }

   [Test]
   public async Task FieldValueSnapshotDeltaCoverageAndHydratedPageWorkDeterministically()
   {
      var strVal = new AuditFieldValue("\"hello\\nworld\"", JsonValueKind.String);
      var intVal = new AuditFieldValue("42", JsonValueKind.Number);
      var dblVal = new AuditFieldValue("3.14", JsonValueKind.Number);
      var boolTrue = new AuditFieldValue("true", JsonValueKind.True);
      var boolFalse = new AuditFieldValue("false", JsonValueKind.False);
      var nullVal = new AuditFieldValue("null", JsonValueKind.Null);

      await Assert.That(strVal.AsString()).IsEqualTo("hello\nworld");
      await Assert.That(intVal.AsInt64()).IsEqualTo(42L);
      await Assert.That(dblVal.AsDouble()).IsEqualTo(3.14d);
      await Assert.That(boolTrue.AsBoolean()).IsTrue();
      await Assert.That(boolFalse.AsBoolean()).IsFalse();
      await Assert.That(nullVal.IsNull).IsTrue();
      await Assert.That(nullVal.ToString()).IsEqualTo("null");
      await Assert.That(strVal.AsInt64()).IsNull();
      await Assert.That(strVal.AsBoolean()).IsNull();

      var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
      var fields = new Dictionary<string, AuditFieldValue>
      {
         ["z"] = intVal,
         ["a"] = boolTrue
      };

      var snapshot = new AuditStateSnapshot(new AuditScopeKey("guild", "1"), "t1", now, AuditSequenceNumber.First, null, 1, false, null, fields);
      var deletedSnapshot = snapshot with { IsDeleted = true, DeletedAtUtc = now.AddMinutes(1) };

      await Assert.That(snapshot.TryGetField("z", out var zVal)).IsTrue();
      await Assert.That(zVal).IsEqualTo(intVal);
      await Assert.That(snapshot.ToJson()).IsEqualTo("{\"a\":true,\"z\":42}");

      var sameDelta = new AuditStateDelta(snapshot, snapshot, new Dictionary<string, AuditFieldDiff>());
      var deleteDelta = new AuditStateDelta(snapshot, deletedSnapshot, new Dictionary<string, AuditFieldDiff>());

      await Assert.That(sameDelta.HasChanges).IsFalse();
      await Assert.That(deleteDelta.HasChanges).IsTrue();

      var emptyCoverage = new AuditTranslationCoverage("de", 0, 0, []);
      var partialCoverage = new AuditTranslationCoverage("de", 1, 2, ["e2"]);

      await Assert.That(emptyCoverage.CoveragePercent).IsEqualTo(100.0);
      await Assert.That(emptyCoverage.IsComplete).IsTrue();
      await Assert.That(partialCoverage.CoveragePercent).IsEqualTo(50.0);
      await Assert.That(partialCoverage.IsComplete).IsFalse();

      var resolved = new Dictionary<string, IReadOnlyDictionary<string, AuditResolvedEntity>>
      {
         ["user"] = new Dictionary<string, AuditResolvedEntity>
         {
            ["u1"] = new AuditResolvedEntity
            {
               EntityType = "user",
               Id = "u1",
               DisplayName = "Alice",
               Raw = 42
            }
         }
      };

      var hydrated = new AuditHydratedPage([], null, false, resolved);

      await Assert.That(hydrated.TryResolve("user", "u1", out var entity)).IsTrue();
      await Assert.That(entity!.DisplayName).IsEqualTo("Alice");
      await Assert.That(entity.TryGetRaw<int>(out var rawInt)).IsTrue();
      await Assert.That(rawInt).IsEqualTo(42);
      await Assert.That(entity.TryGetRaw<string>(out _)).IsFalse();
      await Assert.That(hydrated.TryResolve("user", null, out _)).IsFalse();
      await Assert.That(hydrated.TryResolve("role", "r1", out _)).IsFalse();

      var validResult = AuditChainVerificationResult.Valid(3, new AuditSequenceNumber(3), AuditHash.Genesis);
      var failedResult = AuditChainVerificationResult.Failed(1, AuditSequenceNumber.First, AuditHash.Genesis, null, AuditChainFailureReason.HashMismatch, "bad");

      await Assert.That(validResult.IsValid).IsTrue();
      await Assert.That(failedResult.IsValid).IsFalse();
      await Assert.That(failedResult.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
   }
}
