using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.TimeTravel;

namespace Beskar.Audit.Tests.TimeTravel;

public sealed class TimeTravelTests
{
   [Test]
   public async Task ReconstructCompareAndFieldHistoryHandleDiffsDeletesAndCryptoShreddedPii()
   {
      var clock = new DeterministicTimeProvider();
      var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         },
         hasher: Sha256AuditHasher.Instance,
         hashStateStore: new InMemoryAuditHashStateStore(),
         personalDataProtector: protector);

      var scope = new AuditScopeKey("guild", "g-1");
      var t0 = clock.GetUtcNow();

      await sink.WriteAsync(new AuditRecord
      {
         Id = AuditRecordId.NewId(t0),
         OccurredAtUtc = t0,
         EventCode = "guild.settings.created",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "u-1",
         TargetId = "g-1",
         ScopeSequence = new AuditSequenceNumber(1),
         PayloadJson = """{"name":"Alpha","maxMembers":50}"""
      });

      clock.Advance(TimeSpan.FromMinutes(10));
      var t1 = clock.GetUtcNow();
      var encryptedEmail = protector.Protect("u-subject", "contactEmail", "owner@example.com");

      await sink.WriteAsync(new AuditRecord
      {
         Id = AuditRecordId.NewId(t1),
         OccurredAtUtc = t1,
         EventCode = "guild.settings.updated",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Info,
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "u-2",
         TargetId = "g-1",
         ScopeSequence = new AuditSequenceNumber(2),
         PayloadJson = $$$$"""{"changes":{"name":{"before":"Alpha","after":"Beta"},"contactEmail":{"before":null,"after":"{{{{encryptedEmail}}}}"}}}"""
      });

      clock.Advance(TimeSpan.FromMinutes(10));
      var t2 = clock.GetUtcNow();

      await sink.WriteAsync(new AuditRecord
      {
         Id = AuditRecordId.NewId(t2),
         OccurredAtUtc = t2,
         EventCode = "guild.settings.deleted",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Warning,
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "u-1",
         TargetId = "g-1",
         ScopeSequence = new AuditSequenceNumber(3),
         PayloadJson = """{"changes":{"legacyTag":{"before":"old-tag","after":null}}}"""
      });

      var atT0 = await sink.ReconstructStateAtAsync(scope, "g-1", t0);
      await Assert.That(atT0.IsDeleted).IsFalse();
      await Assert.That(atT0.TryGetField("name", out var nameAtT0)).IsTrue();
      await Assert.That(nameAtT0.RawJson).IsEqualTo("\"Alpha\"");

      var atT1NoProtector = await sink.ReconstructStateAtAsync(scope, "g-1", t1);
      await Assert.That(atT1NoProtector.TryGetField("contactEmail", out var maskedEmail)).IsTrue();
      await Assert.That(maskedEmail.RawJson).IsEqualTo("\"[PERSONAL_DATA]\"");

      var atT1Decrypted = await sink.ReconstructStateAtAsync(scope, "g-1", t1, protector: protector);
      await Assert.That(atT1Decrypted.TryGetField("contactEmail", out var plainEmail)).IsTrue();
      await Assert.That(plainEmail.RawJson).IsEqualTo("\"owner@example.com\"");
      await Assert.That(atT1Decrypted.ToJson()).Contains("\"contactEmail\":\"owner@example.com\"");

      await Assert.That(keyStore.ShredSubject("u-subject")).IsTrue();

      var atT1Shredded = await sink.ReconstructStateAtAsync(scope, "g-1", t1, protector: protector);
      await Assert.That(atT1Shredded.TryGetField("contactEmail", out var erasedEmail)).IsTrue();
      await Assert.That(erasedEmail.RawJson).IsEqualTo("\"[ERASED]\"");

      var atT2 = await sink.ReconstructStateAtAsync(scope, "g-1", t2);
      await Assert.That(atT2.IsDeleted).IsTrue();
      await Assert.That(atT2.DeletedAtUtc).IsEqualTo(t2);
      await Assert.That(atT2.TryGetField("legacyTag", out var legacy)).IsTrue();
      await Assert.That(legacy.RawJson).IsEqualTo("\"old-tag\"");

      var forwardDelta = await sink.CompareStatesAsync(scope, "g-1", t0, t2);
      await Assert.That(forwardDelta.HasChanges).IsTrue();
      await Assert.That(forwardDelta.ChangedFields.ContainsKey("name")).IsTrue();
      await Assert.That(forwardDelta.ChangedFields.ContainsKey("contactEmail")).IsTrue();

      var reverseDelta = await sink.CompareStatesAsync(scope, "g-1", t2, t0);
      await Assert.That(reverseDelta.HasChanges).IsTrue();
      await Assert.That(reverseDelta.From.IsDeleted).IsTrue();
      await Assert.That(reverseDelta.To.IsDeleted).IsFalse();

      var nameHistory = await sink.GetFieldHistoryAsync(scope, "g-1", "name");
      await Assert.That(nameHistory.Count).IsEqualTo(2);
      await Assert.That(nameHistory[0].Before).IsNull();
      await Assert.That(nameHistory[0].After!.Value.RawJson).IsEqualTo("\"Alpha\"");
      await Assert.That(nameHistory[1].Before!.Value.RawJson).IsEqualTo("\"Alpha\"");
      await Assert.That(nameHistory[1].After!.Value.RawJson).IsEqualTo("\"Beta\"");

      await Assert.That(async () => await sink.ReconstructStateAtAsync(AuditScopeKey.Global, "g-1", t2))
         .Throws<ArgumentException>();
      await Assert.That(async () => await sink.CompareStatesAsync(AuditScopeKey.Global, "g-1", t0, t2))
         .Throws<ArgumentException>();
      await Assert.That(async () => await sink.GetFieldHistoryAsync(AuditScopeKey.Global, "g-1", "name"))
         .Throws<ArgumentException>();
   }
}
