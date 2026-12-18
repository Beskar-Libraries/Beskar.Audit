using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Interceptors;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Beskar.Audit.Integrity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.EdgeCases;

public sealed class EfCoreCoverageEdgeTests
{
   [Test]
   public async Task EfCoreCoversSaveCheckpointAllChainFailures22FieldOutboxAndConcurrencyRetry()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      using var signer = new HmacAuditCheckpointSigner("ef-edge-checkpoint-secret-32byte", "k-edge");
      using var wrongSigner = new HmacAuditCheckpointSigner("ef-edge-checkpoint-secret-32byte", "k-wrong");

      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var conflictInserter = new TransientConflictBulkInserter();
      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions
         {
            EnableTransactionalHashChain = true,
            EnableOutbox = true,
            UseBulkInsert = true,
            BulkInserter = conflictInserter,
            MaxConcurrencyRetries = 3
         },
         hasher,
         TimeProvider.System);

      var t0 = clock.GetUtcNow();
      var opId = AuditOperationId.NewId(t0);

      var fullRecord = TestRecordFactory.Create(
         t0,
         eventCode: "edge.full",
         category: "security",
         severity: AuditSeverity.Security,
         scopeType: "tenant",
         scopeId: "t-edge",
         actorId: "u-1",
         targetId: "t-1",
         subjectId: "sub-1",
         message: "Full outbox check",
         payloadJson: """{"k":"v"}""",
         extraJson: """{"x":1}""",
         traceId: "tr-1",
         correlationId: "cor-1",
         operationId: opId,
         clientIp: "198.51.100.2",
         userAgent: "Agent/Edge");

      await sink.WriteAsync(fullRecord);
      await Assert.That(conflictInserter.Attempts).IsEqualTo(2);

      var outboxTarget = new FlakyOutboxSink();
      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(factory, outboxTarget, new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });
      var relayResult = await relay.ProcessBatchAsync();

      await Assert.That(relayResult.Processed).IsEqualTo(1);
      await Assert.That(outboxTarget.Delivered[0].SubjectId).IsEqualTo("sub-1");
      await Assert.That(outboxTarget.Delivered[0].OperationId).IsEqualTo(opId);
      await Assert.That(outboxTarget.Delivered[0].UserAgent).IsEqualTo("Agent/Edge");
      await Assert.That(outboxTarget.Delivered[0].Hash.IsEmpty).IsFalse();

      var reader = new EfCoreAuditReader<TestAuditDbContext>(factory, hasher, clock);
      var scope = new AuditScopeKey("tenant", "t-edge");
      var savedCp = AuditChainVerifier.CreateCheckpoint(
         scope,
         AuditSequenceNumber.First,
         outboxTarget.Delivered[0].Hash,
         signer,
         hasher,
         t0);

      await reader.SaveCheckpointAsync(savedCp);
      var loadedCp = await reader.GetLatestCheckpointAsync(scope);
      await Assert.That(loadedCp).IsNotNull();
      await Assert.That(loadedCp!.Id).IsEqualTo(savedCp.Id);

      var badSigResult = await reader.VerifyChainAsync(scope, savedCp, wrongSigner);
      await Assert.That(badSigResult.FailureReason).IsEqualTo(AuditChainFailureReason.InvalidSignature);

      var wrongHeadCp = AuditChainVerifier.CreateCheckpoint(
         scope,
         AuditSequenceNumber.First,
         AuditHash.Parse(new string('e', 64), CultureInfo.InvariantCulture),
         signer,
         hasher,
         t0);

      var cpMismatch = await reader.VerifyChainAsync(scope, wrongHeadCp, signer);
      await Assert.That(cpMismatch.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);

      var futureCp = AuditChainVerifier.CreateCheckpoint(
         scope,
         new AuditSequenceNumber(5),
         outboxTarget.Delivered[0].Hash,
         signer,
         hasher,
         t0);

      var truncated = await reader.VerifyChainAsync(scope, futureCp, signer);
      await Assert.That(truncated.FailureReason).IsEqualTo(AuditChainFailureReason.CheckpointMismatch);

      await using (var db = factory.CreateDbContext())
      {
         var r1 = TestRecordFactory.Create(t0, scopeType: "fail", scopeId: "missing", eventCode: "m.1");
         db.Set<AuditEntryEntity>().Add(AuditEntryEntity.FromRecord(r1));

         var g1 = TestRecordFactory.Create(t0, scopeType: "fail", scopeId: "gap", eventCode: "g.1");
         var g1h = hasher.ComputeRecordHash(g1, AuditSequenceNumber.First, AuditHash.Genesis);
         var g3 = TestRecordFactory.Create(t0.AddSeconds(1), scopeType: "fail", scopeId: "gap", eventCode: "g.3");
         db.Set<AuditEntryEntity>().AddRange(
            AuditEntryEntity.FromRecord(g1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, g1h)),
            AuditEntryEntity.FromRecord(g3.WithChainStamp(new AuditSequenceNumber(3), g1h, g1h)));

         var p1 = TestRecordFactory.Create(t0, scopeType: "fail", scopeId: "prev", eventCode: "p.1");
         var p1h = hasher.ComputeRecordHash(p1, AuditSequenceNumber.First, AuditHash.Genesis);
         var p2 = TestRecordFactory.Create(t0.AddSeconds(1), scopeType: "fail", scopeId: "prev", eventCode: "p.2");
         var wrongPrev = AuditHash.Parse(new string('f', 64), CultureInfo.InvariantCulture);
         db.Set<AuditEntryEntity>().AddRange(
            AuditEntryEntity.FromRecord(p1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, p1h)),
            AuditEntryEntity.FromRecord(p2.WithChainStamp(new AuditSequenceNumber(2), wrongPrev, p1h)));

         var t1 = TestRecordFactory.Create(t0, scopeType: "fail", scopeId: "tamper", eventCode: "t.1");
         db.Set<AuditEntryEntity>().Add(AuditEntryEntity.FromRecord(t1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, wrongPrev)));

         await db.SaveChangesAsync();
      }

      await Assert.That((await reader.VerifyChainAsync(new AuditScopeKey("fail", "missing"))).FailureReason).IsEqualTo(AuditChainFailureReason.MissingHash);
      await Assert.That((await reader.VerifyChainAsync(new AuditScopeKey("fail", "gap"))).FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);
      await Assert.That((await reader.VerifyChainAsync(new AuditScopeKey("fail", "prev"))).FailureReason).IsEqualTo(AuditChainFailureReason.PreviousHashMismatch);
      await Assert.That((await reader.VerifyChainAsync(new AuditScopeKey("fail", "tamper"))).FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);

      IAuditTrackedEntity mini = new MinimalTrackedEntity { Id = Guid.CreateVersion7(t0), Name = "Mini" };
      await Assert.That(mini.AuditSubjectId).IsNull();
      await Assert.That(mini.AuditCategory).IsNull();
   }
}
