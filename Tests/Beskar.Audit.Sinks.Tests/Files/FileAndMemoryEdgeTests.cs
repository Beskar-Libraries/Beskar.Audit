using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Files;

public sealed class FileAndMemoryEdgeTests
{
   [Test]
   public async Task FileAuditSinkQueryWithOffsetAndZeroLimitReturnsRemainingRecords()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-offset-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();

         await using var sink = new FileAuditSink(tempDir);

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "f.1"));
         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "f.2"));
         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "f.3"));

         var results = new List<AuditRecord>();

         await foreach (var rec in sink.QueryAsync(new AuditQuery
         {
            Offset = 1,
            Limit = 0,
            SortDirection = AuditSortDirection.Ascending
         }))
         {
            results.Add(rec);
         }

         await Assert.That(results.Count).IsEqualTo(2);
         await Assert.That(results[0].EventCode).IsEqualTo("f.2");
         await Assert.That(results[1].EventCode).IsEqualTo("f.3");
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task InMemoryAuditSinkQueryWithOffsetAndZeroLimitReturnsRemainingRecords()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink();

      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "m.1"));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "m.2"));
      await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(2), eventCode: "m.3"));

      var results = new List<AuditRecord>();

      await foreach (var rec in sink.QueryAsync(new AuditQuery
      {
         Offset = 1,
         Limit = 0,
         SortDirection = AuditSortDirection.Ascending
      }))
      {
         results.Add(rec);
      }

      await Assert.That(results.Count).IsEqualTo(2);
      await Assert.That(results[0].EventCode).IsEqualTo("m.2");
      await Assert.That(results[1].EventCode).IsEqualTo("m.3");
   }

   [Test]
   public async Task FileAuditSinkRejectsPathTraversalAndWildcardFilePrefix()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-prefix-" + Guid.NewGuid().ToString("N"));

      try
      {
         await Assert.That(() => new FileAuditSink(new FileAuditSinkOptions
         {
            DirectoryPath = tempDir,
            FilePrefix = "../escape"
         })).Throws<ArgumentException>();

         await Assert.That(() => new FileAuditSink(new FileAuditSinkOptions
         {
            DirectoryPath = tempDir,
            FilePrefix = "*"
         })).Throws<ArgumentException>();
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task FileAuditSinkDeleteFilesAsyncRejectsPathsOutsideSinkDirectory()
   {
      var rootDir = Path.Combine(Path.GetTempPath(), "beskar-audit-del-" + Guid.NewGuid().ToString("N"));
      var sinkDir = Path.Combine(rootDir, "audit");
      var outsideFile = Path.Combine(rootDir, "important.txt");

      try
      {
         Directory.CreateDirectory(rootDir);
         await File.WriteAllTextAsync(outsideFile, "do-not-delete");

         await using var sink = new FileAuditSink(sinkDir);

         await Assert.That(async () => await sink.DeleteFilesAsync([outsideFile])).Throws<ArgumentException>();
         await Assert.That(File.Exists(outsideFile)).IsTrue();
      }
      finally
      {
         if (Directory.Exists(rootDir))
         {
            Directory.Delete(rootDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task FileAuditSinkSkipsCorruptWrongTypeJsonLinesWithoutCrashing()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-corrupt-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         string segment;

         await using (var writerSink = new FileAuditSink(tempDir))
         {
            await writerSink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "valid.event"));
            await writerSink.FlushAsync();
            segment = writerSink.GetLogFiles()[0];
         }

         await File.AppendAllTextAsync(segment, "{\"code\":123}\n");

         await using var readerSink = new FileAuditSink(tempDir);
         var count = await readerSink.CountAsync(new AuditQuery());

         await Assert.That(count).IsEqualTo(1);
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task FileAuditSinkDefaultConstructorDetectsPayloadTamperingDuringVerifyChain()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-tamper-" + Guid.NewGuid().ToString("N"));

      try
      {
         var clock = new DeterministicTimeProvider();
         string segment;

         await using (var writerSink = new FileAuditSink(tempDir))
         {
            var recorder = new AuditRecorder(
               writerSink,
               new AuditRecorderOptions
               {
                  TimeProvider = clock,
                  HashChainMode = AuditHashChainMode.InRecorder
               });

            await recorder.RecordRawAsync(
               "guild.member.banned",
               "guild",
               "g-1",
               actorId: "u-mod",
               fields: static (ref AuditExtraFieldsWriter w) => w.Add("reason", "spam"));

            await writerSink.FlushAsync();
            segment = writerSink.GetLogFiles()[0];
         }

         var original = await File.ReadAllTextAsync(segment);
         await File.WriteAllTextAsync(segment, original.Replace("spam", "none", StringComparison.Ordinal));

         await using var verifierSink = new FileAuditSink(tempDir);
         var verification = await verifierSink.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));

         await Assert.That(verification.IsValid).IsFalse();
         await Assert.That(verification.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task InMemoryAuditSinkVerifyChainIsolatesGlobalScopeFromScopedRecords()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock,
            HashChainMode = AuditHashChainMode.InRecorder
         });

      await recorder.RecordRawAsync("system.boot", scopeType: null, scopeId: null);
      await recorder.RecordRawAsync("guild.create", scopeType: "guild", scopeId: "g-1");

      var globalVerification = await sink.VerifyChainAsync(AuditScopeKey.Global);

      await Assert.That(globalVerification.IsValid).IsTrue();
      await Assert.That(globalVerification.VerifiedCount).IsEqualTo(1);
   }
}
