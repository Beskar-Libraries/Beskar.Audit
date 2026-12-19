using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.TimeTravel;

namespace Beskar.Audit.Tests.TimeTravel;

public sealed class AuditTimeTravelEdgeTests
{
   private static readonly AuditScopeKey Scope = new("tenant", "t-1");

   private static AuditRecord CreateTargetRecord(
      DateTimeOffset ts,
      string targetId,
      string eventCode,
      string payloadJson,
      long sequence = 1,
      string? actorId = "actor-1")
      => new()
      {
         Id = AuditRecordId.NewId(ts),
         OccurredAtUtc = ts,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "entity",
         Severity = AuditSeverity.Info,
         ScopeType = Scope.ScopeType,
         ScopeId = Scope.ScopeId,
         ActorId = actorId,
         TargetId = targetId,
         ScopeSequence = new AuditSequenceNumber(sequence),
         PayloadJson = payloadJson
      };

   [Test]
   public async Task ReconstructStateAtAsyncReturnsEmptySnapshotForUnknownTarget()
   {
      var sink = new InMemoryAuditSink();
      var asOf = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

      var snapshot = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "missing-entity", asOf);

      await Assert.That(snapshot.AppliedEventCount).IsEqualTo(0);
      await Assert.That(snapshot.IsDeleted).IsFalse();
      await Assert.That(snapshot.DeletedAtUtc).IsNull();
      await Assert.That(snapshot.LastAppliedRecordId).IsNull();
      await Assert.That(snapshot.LastAppliedSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(snapshot.Fields.Count).IsEqualTo(0);
   }

   [Test]
   public async Task ReconstructStateAtAsyncSkipsCorruptArrayScalarAndEmptyJsonPayloads()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-1", "entity.bad1", "{corrupt", 1));
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-1", "entity.bad2", "[1,2,3]", 2));
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-1", "entity.bad3", "\"scalar\"", 3));
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-1", "entity.empty", "{}", 4));
      clock.Advance(TimeSpan.FromSeconds(1));
      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-1", "entity.good", "{\"status\":\"active\"}", 5));

      var snapshot = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-1", clock.GetUtcNow());

      await Assert.That(snapshot.AppliedEventCount).IsEqualTo(1);
      await Assert.That(snapshot.TryGetField("status", out var status)).IsTrue();
      await Assert.That(status.AsString()).IsEqualTo("active");
   }

   [Test]
   public async Task ReconstructStateAtAsyncResurrectsEntityAfterDeleteWhenFieldsApplied()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-res", "entity.created", "{\"name\":\"v1\"}", 1));
      clock.Advance(TimeSpan.FromSeconds(5));
      var deletedAt = clock.GetUtcNow();
      await sink.WriteAsync(CreateTargetRecord(deletedAt, "e-res", "entity.deleted", "{}", 2));
      clock.Advance(TimeSpan.FromSeconds(5));
      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-res", "entity.restored", "{\"changes\":{\"name\":{\"before\":\"v1\",\"after\":\"v2\"}}}", 3));

      var atDelete = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-res", deletedAt);
      var atRestore = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-res", clock.GetUtcNow());

      await Assert.That(atDelete.IsDeleted).IsTrue();
      await Assert.That(atDelete.DeletedAtUtc).IsEqualTo(deletedAt);
      await Assert.That(atDelete.TryGetField("name", out var beforeRestoreName)).IsTrue();
      await Assert.That(beforeRestoreName.AsString()).IsEqualTo("v1");

      await Assert.That(atRestore.IsDeleted).IsFalse();
      await Assert.That(atRestore.DeletedAtUtc).IsNull();
      await Assert.That(atRestore.TryGetField("name", out var afterRestoreName)).IsTrue();
      await Assert.That(afterRestoreName.AsString()).IsEqualTo("v2");
   }

   [Test]
   public async Task ReconstructStateAtAsyncHandlesNullToValueAndValueToNullTransitions()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      var t0 = clock.GetUtcNow();
      await sink.WriteAsync(CreateTargetRecord(t0, "e-null", "entity.created", "{\"nickname\":null}", 1));

      clock.Advance(TimeSpan.FromSeconds(10));
      var t1 = clock.GetUtcNow();
      await sink.WriteAsync(CreateTargetRecord(t1, "e-null", "entity.updated", "{\"changes\":{\"nickname\":{\"before\":null,\"after\":\"Ace\"}}}", 2));

      clock.Advance(TimeSpan.FromSeconds(10));
      var t2 = clock.GetUtcNow();
      await sink.WriteAsync(CreateTargetRecord(t2, "e-null", "entity.updated", "{\"changes\":{\"nickname\":{\"before\":\"Ace\",\"after\":null}}}", 3));

      var snap0 = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-null", t0);
      var snap1 = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-null", t1);
      var snap2 = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-null", t2);

      await Assert.That(snap0.Fields["nickname"].IsNull).IsTrue();
      await Assert.That(snap1.Fields["nickname"].AsString()).IsEqualTo("Ace");
      await Assert.That(snap2.Fields["nickname"].IsNull).IsTrue();
   }

   [Test]
   public async Task CompareStatesAsyncIdentifiesAddedRemovedUnchangedAndEqualTimestampSnapshots()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      var t0 = clock.GetUtcNow();
      await sink.WriteAsync(CreateTargetRecord(t0, "e-cmp", "entity.created", "{\"keep\":1,\"change\":\"a\"}", 1));

      clock.Advance(TimeSpan.FromSeconds(10));
      var t1 = clock.GetUtcNow();
      await sink.WriteAsync(CreateTargetRecord(t1, "e-cmp", "entity.updated", "{\"changes\":{\"change\":{\"before\":\"a\",\"after\":\"b\"},\"added\":{\"before\":null,\"after\":99}}}", 2));

      var equalDelta = await AuditTimeTravel.CompareStatesAsync(sink, Scope, "e-cmp", t1, t1);
      await Assert.That(equalDelta.HasChanges).IsFalse();
      await Assert.That(equalDelta.ChangedFields.Count).IsEqualTo(0);

      var forward = await AuditTimeTravel.CompareStatesAsync(sink, Scope, "e-cmp", t0, t1);
      await Assert.That(forward.HasChanges).IsTrue();
      await Assert.That(forward.ChangedFields.ContainsKey("keep")).IsFalse();
      await Assert.That(forward.ChangedFields["change"].Before!.Value.AsString()).IsEqualTo("a");
      await Assert.That(forward.ChangedFields["change"].After!.Value.AsString()).IsEqualTo("b");
      await Assert.That(forward.ChangedFields["added"].Before).IsNull();
      await Assert.That(forward.ChangedFields["added"].After!.Value.AsInt64()).IsEqualTo(99L);

      var reverse = await AuditTimeTravel.CompareStatesAsync(sink, Scope, "e-cmp", t1, t0);
      await Assert.That(reverse.ChangedFields["added"].Before!.Value.AsInt64()).IsEqualTo(99L);
      await Assert.That(reverse.ChangedFields["added"].After).IsNull();
   }

   [Test]
   public async Task ReconstructStateAtAsyncDecryptsAndShredsNestedObjectsAndArrays()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var encEmail = protector.Protect("sub-nest", "email", "nested@example.com");
      var encTag = protector.Protect("sub-nest", "tags", "vip-secret");

      var payload = $"{{\"profile\":{{\"email\":\"{encEmail}\",\"tier\":2}},\"tags\":[\"{encTag}\",\"public\"]}}";
      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-nest", "entity.updated", payload, 1));

      var masked = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-nest", clock.GetUtcNow(), protector: null);
      await Assert.That(masked.Fields["profile"].RawJson).Contains("[PERSONAL_DATA]");
      await Assert.That(masked.Fields["tags"].RawJson).Contains("[PERSONAL_DATA]");
      await Assert.That(masked.Fields["tags"].RawJson).Contains("public");

      var decrypted = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-nest", clock.GetUtcNow(), protector: protector);
      await Assert.That(decrypted.Fields["profile"].RawJson).Contains("nested@example.com");
      await Assert.That(decrypted.Fields["tags"].RawJson).Contains("vip-secret");

      keyStore.ShredSubject("sub-nest");

      var shredded = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-nest", clock.GetUtcNow(), protector: protector);
      await Assert.That(shredded.Fields["profile"].RawJson).Contains("[ERASED]");
      await Assert.That(shredded.Fields["tags"].RawJson).Contains("[ERASED]");
      await Assert.That(shredded.Fields["profile"].RawJson).DoesNotContain("nested@example.com");
      await Assert.That(shredded.Fields["tags"].RawJson).DoesNotContain("vip-secret");
   }

   [Test]
   public async Task GetFieldHistoryAsyncRespectsTimeBoundsCaseInsensitivityAndCryptoShredding()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var t0 = clock.GetUtcNow();
      var enc0 = protector.Protect("sub-hist", "Email", "zero@example.com");
      await sink.WriteAsync(CreateTargetRecord(t0, "e-hist", "entity.created", $"{{\"Email\":\"{enc0}\"}}", 1));

      clock.Advance(TimeSpan.FromMinutes(1));
      var t1 = clock.GetUtcNow();
      var enc1 = protector.Protect("sub-hist", "email", "one@example.com");
      await sink.WriteAsync(CreateTargetRecord(t1, "e-hist", "entity.updated", $"{{\"changes\":{{\"email\":{{\"before\":\"{enc0}\",\"after\":\"{enc1}\"}}}}}}", 2));

      clock.Advance(TimeSpan.FromMinutes(1));
      var t2 = clock.GetUtcNow();
      await sink.WriteAsync(CreateTargetRecord(t2, "e-hist", "entity.bad", "{corrupt", 3));
      await sink.WriteAsync(CreateTargetRecord(t2, "e-hist", "entity.arr", "[1,2]", 4));

      var bounded = await AuditTimeTravel.GetFieldHistoryAsync(sink, Scope, "e-hist", "EMAIL", fromUtc: t1, toUtc: t2, protector: protector);

      await Assert.That(bounded.Count).IsEqualTo(1);
      await Assert.That(bounded[0].Before!.Value.AsString()).IsEqualTo("zero@example.com");
      await Assert.That(bounded[0].After!.Value.AsString()).IsEqualTo("one@example.com");

      keyStore.ShredSubject("sub-hist");

      var afterShred = await AuditTimeTravel.GetFieldHistoryAsync(sink, Scope, "e-hist", "email", protector: protector);

      await Assert.That(afterShred.Count).IsEqualTo(2);
      await Assert.That(afterShred[0].After!.Value.AsString()).IsEqualTo("[ERASED]");
      await Assert.That(afterShred[1].Before!.Value.AsString()).IsEqualTo("[ERASED]");
      await Assert.That(afterShred[1].After!.Value.AsString()).IsEqualTo("[ERASED]");
   }

   [Test]
   public async Task ReconstructStateAtAsyncHonorsEventCodesFilter()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-flt", "entity.config", "{\"tier\":1}", 1));
      clock.Advance(TimeSpan.FromSeconds(5));
      await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-flt", "entity.noise", "{\"tier\":99}", 2));

      var filtered = await AuditTimeTravel.ReconstructStateAtAsync(
         sink,
         Scope,
         "e-flt",
         clock.GetUtcNow(),
         eventCodes: ["entity.config"]);

      await Assert.That(filtered.AppliedEventCount).IsEqualTo(1);
      await Assert.That(filtered.Fields["tier"].AsInt64()).IsEqualTo(1L);
   }

   [Test]
   public async Task ReconstructStateAtAsyncScansUnboundedHistoryBeyondFiftyEvents()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      for (var i = 1; i <= 75; i++)
      {
         clock.Advance(TimeSpan.FromSeconds(1));
         var payload = string.Create(CultureInfo.InvariantCulture, $"{{\"counter\":{i}}}");
         await sink.WriteAsync(CreateTargetRecord(clock.GetUtcNow(), "e-many", "entity.tick", payload, i));
      }

      var snapshot = await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-many", clock.GetUtcNow());

      await Assert.That(snapshot.AppliedEventCount).IsEqualTo(75);
      await Assert.That(snapshot.Fields["counter"].AsInt64()).IsEqualTo(75L);
   }

   [Test]
   public async Task ReconstructStateAtAsyncHonorsCancellationAndValidatesArguments()
   {
      var sink = new InMemoryAuditSink();
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      await sink.WriteAsync(CreateTargetRecord(now, "e-ct", "entity.tick", "{\"k\":1}", 1));

      using var cts = new CancellationTokenSource();
      cts.Cancel();

      await Assert.That(async () => await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "e-ct", now, ct: cts.Token))
         .Throws<OperationCanceledException>();

      await Assert.That(async () => await AuditTimeTravel.ReconstructStateAtAsync(null!, Scope, "e", now)).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditTimeTravel.ReconstructStateAtAsync(sink, Scope, "   ", now)).Throws<ArgumentException>();
      await Assert.That(async () => await AuditTimeTravel.CompareStatesAsync(null!, Scope, "e", now, now)).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditTimeTravel.CompareStatesAsync(sink, Scope, "   ", now, now)).Throws<ArgumentException>();
      await Assert.That(async () => await AuditTimeTravel.GetFieldHistoryAsync(null!, Scope, "e", "f")).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditTimeTravel.GetFieldHistoryAsync(sink, Scope, "   ", "f")).Throws<ArgumentException>();
      await Assert.That(async () => await AuditTimeTravel.GetFieldHistoryAsync(sink, Scope, "e", "   ")).Throws<ArgumentException>();
   }
}
