using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Files;

public sealed class FileAuditSinkComprehensiveTests
{
   [Test]
   public async Task PurgeExpiredAsyncAtomicPartialFileRewritePreservesRetainedRecordsLeavesNoTmpFilesAndAllowsFurtherWrites()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var t0 = clock.GetUtcNow();

         await using var sink = new FileAuditSink(
            new FileAuditSinkOptions
            {
               DirectoryPath = tempDir,
               FilePrefix = "partial",
               MaxFileSizeBytes = 0,
               FlushImmediately = true
            });

         var expired1 = TestRecordFactory.Create(t0, eventCode: "old.1", severity: AuditSeverity.Info);
         var retained1 = TestRecordFactory.Create(t0.AddDays(1), eventCode: "keep.1", severity: AuditSeverity.Security);
         var expired2 = TestRecordFactory.Create(t0.AddHours(1), eventCode: "old.2", severity: AuditSeverity.Info);
         var retained2 = TestRecordFactory.Create(t0.AddDays(2), eventCode: "keep.2", severity: AuditSeverity.Security);

         await sink.WriteBatchAsync([expired1, retained1, expired2, retained2]);

         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(1);

         var policy = new AuditRetentionPolicy
         {
            DefaultRetention = TimeSpan.FromDays(1)
         };

         policy.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(1);
         policy.SeverityRetention[AuditSeverity.Security] = TimeSpan.FromDays(365);

         var removed = await sink.PurgeExpiredAsync(policy, nowUtc: t0.AddDays(5));

         await Assert.That(removed).IsEqualTo(2);
         await Assert.That(Directory.GetFiles(tempDir, "*.tmp").Length).IsEqualTo(0);
         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(1);

         var afterPurge = await ReadAllAscendingAsync(sink);

         await Assert.That(afterPurge.Count).IsEqualTo(2);
         await Assert.That(afterPurge[0].EventCode).IsEqualTo("keep.1");
         await Assert.That(afterPurge[1].EventCode).IsEqualTo("keep.2");

         var postWrite = TestRecordFactory.Create(t0.AddDays(6), eventCode: "post.purge");
         await sink.WriteAsync(postWrite);

         await Assert.That(await sink.CountAsync(new AuditQuery())).IsEqualTo(3);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task PurgeExpiredAsyncNoOpWhenNothingExpiredPreservesSegmentUntouched()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var t0 = clock.GetUtcNow();

         await using var sink = new FileAuditSink(tempDir, filePrefix: "noop", maxFileSizeBytes: 0);

         await sink.WriteAsync(TestRecordFactory.Create(t0, eventCode: "fresh.1", severity: AuditSeverity.Security));
         await sink.WriteAsync(TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "fresh.2", severity: AuditSeverity.Security));

         var policy = new AuditRetentionPolicy
         {
            DefaultRetention = TimeSpan.FromDays(30)
         };

         var removed = await sink.PurgeExpiredAsync(policy, nowUtc: t0.AddHours(1));

         await Assert.That(removed).IsEqualTo(0);
         await Assert.That(Directory.GetFiles(tempDir, "*.tmp").Length).IsEqualTo(0);
         await Assert.That(await sink.CountAsync(new AuditQuery())).IsEqualTo(2);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task PurgeExpiredAsyncDeletesSegmentFileWhenEveryRecordExpired()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var t0 = clock.GetUtcNow();

         await using var sink = new FileAuditSink(tempDir, filePrefix: "allold", maxFileSizeBytes: 0);

         await sink.WriteBatchAsync(
         [
            TestRecordFactory.Create(t0, eventCode: "exp.1", severity: AuditSeverity.Trace),
            TestRecordFactory.Create(t0.AddMinutes(1), eventCode: "exp.2", severity: AuditSeverity.Trace)
         ]);

         var policy = new AuditRetentionPolicy();
         policy.SeverityRetention[AuditSeverity.Trace] = TimeSpan.FromDays(1);

         var removed = await sink.PurgeExpiredAsync(policy, nowUtc: t0.AddDays(5));

         await Assert.That(removed).IsEqualTo(2);
         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(0);
         await Assert.That(await sink.CountAsync(new AuditQuery())).IsEqualTo(0);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task PurgeExpiredAsyncPreservesRecordsInLegalHoldScope()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var t0 = clock.GetUtcNow();
         var heldScope = new AuditScopeKey("guild", "held-1");

         await using var sink = new FileAuditSink(tempDir, filePrefix: "hold", maxFileSizeBytes: 0);

         await sink.WriteBatchAsync(
         [
            TestRecordFactory.Create(t0, eventCode: "held.ev", severity: AuditSeverity.Trace, scopeType: "guild", scopeId: "held-1"),
            TestRecordFactory.Create(t0, eventCode: "normal.ev", severity: AuditSeverity.Trace, scopeType: "guild", scopeId: "normal-1")
         ]);

         var policy = new AuditRetentionPolicy().PlaceLegalHold(heldScope);
         policy.SeverityRetention[AuditSeverity.Trace] = TimeSpan.FromDays(1);

         var removed = await sink.PurgeExpiredAsync(policy, nowUtc: t0.AddDays(10));
         var remaining = await ReadAllAscendingAsync(sink);

         await Assert.That(removed).IsEqualTo(1);
         await Assert.That(remaining.Count).IsEqualTo(1);
         await Assert.That(remaining[0].EventCode).IsEqualTo("held.ev");
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task CrashRecoveryWithTruncatedEofLineRecoversValidRecordsAndResumesCleanlyAcrossRestart()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var hasher = Sha256AuditHasher.Instance;
         var scope = new AuditScopeKey("guild", "crash-1");
         var t0 = clock.GetUtcNow();

         var d1 = TestRecordFactory.Create(t0, eventCode: "crash.1", scopeType: "guild", scopeId: "crash-1");
         var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
         var r1 = d1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

         var d2 = TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "crash.2", scopeType: "guild", scopeId: "crash-1");
         var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), h1);
         var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), h1, h2);

         string segmentPath;

         await using (var firstSink = new FileAuditSink(tempDir, filePrefix: "crash", hasher: hasher))
         {
            await firstSink.WriteBatchAsync([r1, r2]);
            await firstSink.FlushAsync();
            segmentPath = firstSink.GetLogFiles()[0];
         }

         await File.AppendAllTextAsync(segmentPath, "{\"id\":\"01940000-0000-7000-8000-000000000009\",\"code\":\"trunc");

         await using var restartedSink = new FileAuditSink(tempDir, filePrefix: "crash", hasher: hasher);

         await Assert.That(await restartedSink.CountAsync(new AuditQuery())).IsEqualTo(2);

         var recovered = await ReadAllAscendingAsync(restartedSink);
         await Assert.That(recovered.Select(static r => r.EventCode).SequenceEqual(["crash.1", "crash.2"])).IsTrue();

         var preResumeCheck = await restartedSink.VerifyChainAsync(scope);
         await Assert.That(preResumeCheck.IsValid).IsTrue();
         await Assert.That(preResumeCheck.VerifiedCount).IsEqualTo(2);

         var d3 = TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "crash.3", scopeType: "guild", scopeId: "crash-1");
         var h3 = hasher.ComputeRecordHash(d3, new AuditSequenceNumber(3), h2);
         var r3 = d3.WithChainStamp(new AuditSequenceNumber(3), h2, h3);

         await restartedSink.WriteAsync(r3);

         await Assert.That(await restartedSink.CountAsync(new AuditQuery())).IsEqualTo(3);

         var postResumeCheck = await restartedSink.VerifyChainAsync(scope);
         await Assert.That(postResumeCheck.IsValid).IsTrue();
         await Assert.That(postResumeCheck.VerifiedCount).IsEqualTo(3);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task RapidRestartsAcrossExistingDirectoryAvoidFilenameCollisionsAndPreserveEveryRecord()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         const int restartCount = 12;

         for (var i = 0; i < restartCount; i++)
         {
            await using var sink = new FileAuditSink(tempDir, filePrefix: "restart");
            await sink.WriteAsync(TestRecordFactory.Create(
               clock.GetUtcNow().AddSeconds(i),
               eventCode: string.Create(CultureInfo.InvariantCulture, $"restart.{i}")));
         }

         await using var reader = new FileAuditSink(tempDir, filePrefix: "restart");

         await Assert.That(reader.GetLogFiles().Count).IsEqualTo(restartCount);
         await Assert.That(await reader.CountAsync(new AuditQuery())).IsEqualTo(restartCount);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task CrossSegmentChainVerificationDetectsSequenceGapWhenMiddleSegmentDeleted()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var hasher = Sha256AuditHasher.Instance;
         var scope = new AuditScopeKey("guild", "seg-gap");
         var t0 = clock.GetUtcNow();

         await using var sink = new FileAuditSink(tempDir, filePrefix: "seggap", maxFileSizeBytes: 50, hasher: hasher);

         var d1 = TestRecordFactory.Create(t0, eventCode: "seg.1", scopeType: "guild", scopeId: "seg-gap");
         var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
         var r1 = d1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

         var d2 = TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "seg.2", scopeType: "guild", scopeId: "seg-gap");
         var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), h1);
         var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), h1, h2);

         var d3 = TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "seg.3", scopeType: "guild", scopeId: "seg-gap");
         var h3 = hasher.ComputeRecordHash(d3, new AuditSequenceNumber(3), h2);
         var r3 = d3.WithChainStamp(new AuditSequenceNumber(3), h2, h3);

         await sink.WriteAsync(r1);
         await sink.WriteAsync(r2);
         await sink.WriteAsync(r3);

         var files = sink.GetLogFiles();
         await Assert.That(files.Count).IsEqualTo(3);

         await sink.DeleteFilesAsync([files[1]]);

         var verification = await sink.VerifyChainAsync(scope);

         await Assert.That(verification.IsValid).IsFalse();
         await Assert.That(verification.FailureReason).IsEqualTo(AuditChainFailureReason.SequenceGap);
         await Assert.That(verification.VerifiedCount).IsEqualTo(1);
         await Assert.That(verification.LastVerifiedSequence).IsEqualTo(AuditSequenceNumber.First);
         await Assert.That(verification.FirstInvalidRecordId).IsEqualTo(r3.Id);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task CrossSegmentChainVerificationDetectsPreviousHashMismatchAndMissingHash()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var hasher = Sha256AuditHasher.Instance;
         var t0 = clock.GetUtcNow();

         await using var sink = new FileAuditSink(tempDir, filePrefix: "forensic", maxFileSizeBytes: 50, hasher: hasher);

         var scopeMismatch = new AuditScopeKey("guild", "bad-prev");
         var d1 = TestRecordFactory.Create(t0, eventCode: "p.1", scopeType: "guild", scopeId: "bad-prev");
         var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
         var r1 = d1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

         var wrongPrev = AuditHash.Parse(new string('c', 64), CultureInfo.InvariantCulture);
         var d2 = TestRecordFactory.Create(t0.AddSeconds(1), eventCode: "p.2", scopeType: "guild", scopeId: "bad-prev");
         var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), wrongPrev);
         var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), wrongPrev, h2);

         await sink.WriteAsync(r1);
         await sink.WriteAsync(r2);

         var mismatch = await sink.VerifyChainAsync(scopeMismatch);
         await Assert.That(mismatch.IsValid).IsFalse();
         await Assert.That(mismatch.FailureReason).IsEqualTo(AuditChainFailureReason.PreviousHashMismatch);
         await Assert.That(mismatch.FirstInvalidRecordId).IsEqualTo(r2.Id);

         var scopeMissing = new AuditScopeKey("guild", "no-hash");
         var unhashed = TestRecordFactory.Create(t0.AddSeconds(2), eventCode: "u.1", scopeType: "guild", scopeId: "no-hash");
         await sink.WriteAsync(unhashed);

         var missing = await sink.VerifyChainAsync(scopeMissing);
         await Assert.That(missing.IsValid).IsFalse();
         await Assert.That(missing.FailureReason).IsEqualTo(AuditChainFailureReason.MissingHash);
         await Assert.That(missing.FirstInvalidRecordId).IsEqualTo(unhashed.Id);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task MaxFileSizeBytesZeroDisablesSegmentRotation()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         await using var sink = new FileAuditSink(tempDir, filePrefix: "unlimited", maxFileSizeBytes: 0);

         for (var i = 0; i < 40; i++)
         {
            await sink.WriteAsync(TestRecordFactory.Create(
               clock.GetUtcNow().AddSeconds(i),
               eventCode: string.Create(CultureInfo.InvariantCulture, $"unlim.{i}"),
               message: new string('x', 500)));
         }

         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(1);
         await Assert.That(await sink.CountAsync(new AuditQuery())).IsEqualTo(40);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task FlushImmediatelyTrueProvidesImmediateCrossReaderVisibilityWithoutExplicitFlush()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();

         await using var writer = new FileAuditSink(
            new FileAuditSinkOptions
            {
               DirectoryPath = tempDir,
               FilePrefix = "vis",
               FlushImmediately = true
            });

         await using var reader = new FileAuditSink(
            new FileAuditSinkOptions
            {
               DirectoryPath = tempDir,
               FilePrefix = "vis",
               FlushImmediately = true
            });

         await writer.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "immediate.visible"));

         var count = await reader.CountAsync(new AuditQuery { EventCodes = ["immediate.visible"] });
         await Assert.That(count).IsEqualTo(1);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task SingleRecordExceedingMaxFileSizeBytesWritesCleanlyAndNextWriteRotates()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         await using var sink = new FileAuditSink(tempDir, filePrefix: "oversized", maxFileSizeBytes: 100);

         var large = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "big.1", message: new string('M', 500));
         var small = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "small.2", message: "ok");

         await sink.WriteAsync(large);
         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(1);

         await sink.WriteAsync(small);
         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(2);

         var records = await ReadAllAscendingAsync(sink);
         await Assert.That(records.Count).IsEqualTo(2);
         await Assert.That(records[0].Message).IsEqualTo(large.Message);
         await Assert.That(records[1].EventCode).IsEqualTo("small.2");
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task LargeRecordExceeding64KiBShrinksBufferAndAllowsSubsequentWrites()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         await using var sink = new FileAuditSink(tempDir, filePrefix: "largebuf", maxFileSizeBytes: 0);

         var hugePayload = "{\"blob\":\"" + new string('Z', 75_000) + "\"}";
         var hugeRecord = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "huge.1", payloadJson: hugePayload);
         var followUp = TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "small.2", payloadJson: "{\"ok\":true}");

         await sink.WriteAsync(hugeRecord);
         await sink.WriteAsync(followUp);

         var records = await ReadAllAscendingAsync(sink);

         await Assert.That(records.Count).IsEqualTo(2);
         await Assert.That(records[0].PayloadJson).IsEqualTo(hugePayload);
         await Assert.That(records[1].PayloadJson).IsEqualTo("{\"ok\":true}");
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task DeleteFilesAsyncDeletingActiveOpenSegmentAllowsSubsequentWrites()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         await using var sink = new FileAuditSink(tempDir, filePrefix: "active", maxFileSizeBytes: 0);

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "before.delete"));

         var activeFiles = sink.GetLogFiles();
         await Assert.That(activeFiles.Count).IsEqualTo(1);

         await sink.DeleteFilesAsync(activeFiles);
         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(0);

         await sink.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow().AddSeconds(1), eventCode: "after.delete"));

         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(1);
         var records = await ReadAllAscendingAsync(sink);
         await Assert.That(records.Count).IsEqualTo(1);
         await Assert.That(records[0].EventCode).IsEqualTo("after.delete");
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task DeleteFilesAsyncIgnoresMissingFileInsideDirectoryAndRejectsSiblingPrefixTraversal()
   {
      var rootDir = CreateTempDir();
      var sinkDir = Path.Combine(rootDir, "audit");
      var siblingDir = Path.Combine(rootDir, "audit-evil");
      var siblingFile = Path.Combine(siblingDir, "secret.ndjson");

      try
      {
         Directory.CreateDirectory(siblingDir);
         await File.WriteAllTextAsync(siblingFile, "protected");

         await using var sink = new FileAuditSink(sinkDir);

         var missingInside = Path.Combine(sinkDir, "does-not-exist.ndjson");
         await sink.DeleteFilesAsync([missingInside]);

         await Assert.That(async () => await sink.DeleteFilesAsync([siblingFile]))
            .Throws<ArgumentException>();
         await Assert.That(File.Exists(siblingFile)).IsTrue();

         await Assert.That(async () => await sink.DeleteFilesAsync(["   "]))
            .Throws<ArgumentException>();
         await Assert.That(async () => await sink.DeleteFilesAsync([null!]))
            .Throws<ArgumentException>();
         await Assert.That(async () => await sink.DeleteFilesAsync(null!))
            .Throws<ArgumentNullException>();
      }
      finally
      {
         CleanupTempDir(rootDir);
      }
   }

   [Test]
   public async Task ConstructorValidatesFilePrefixAndOptionsGuards()
   {
      var tempDir = CreateTempDir();

      try
      {
         await Assert.That(() => new FileAuditSink(options: null!)).Throws<ArgumentNullException>();

         string[] invalidPrefixes = ["", "   ", ".", "..", "a..b", "a/b", "a\\b", "a*b", "a?b", "a:b"];

         for (var i = 0; i < invalidPrefixes.Length; i++)
         {
            var prefix = invalidPrefixes[i];

            await Assert.That(() => new FileAuditSink(new FileAuditSinkOptions
            {
               DirectoryPath = tempDir,
               FilePrefix = prefix
            })).Throws<ArgumentException>();
         }
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task WriteBatchAsyncValidatesNullElementsBeforeWritingAnyRecord()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         await using var sink = new FileAuditSink(tempDir, filePrefix: "atomic");
         var valid = TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "should.not.persist");

         await Assert.That(async () => await sink.WriteBatchAsync([valid, null!]))
            .Throws<ArgumentNullException>();

         await Assert.That(await sink.CountAsync(new AuditQuery())).IsEqualTo(0);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConcurrentWritersReadersAndFlushesLoseZeroRecordsAndProduceValidNdjson(CancellationToken ct)
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();

         await using var sink = new FileAuditSink(
            new FileAuditSinkOptions
            {
               DirectoryPath = tempDir,
               FilePrefix = "conc",
               MaxFileSizeBytes = 8 * 1024,
               FlushImmediately = false
            });

         const int writerCount = 4;
         const int perWriter = 30;
         using var barrier = new CountdownEvent(writerCount + 2);

         var writerTasks = new Task[writerCount];

         for (var w = 0; w < writerCount; w++)
         {
            var workerId = w;
            writerTasks[w] = Task.Run(
               async () =>
               {
                  barrier.Signal();
                  barrier.Wait(ct);

                  for (var i = 0; i < perWriter; i++)
                  {
                     var rec = TestRecordFactory.Create(
                        clock.GetUtcNow().AddMilliseconds((workerId * 1000) + i),
                        eventCode: string.Create(CultureInfo.InvariantCulture, $"conc.{workerId}.{i}"));

                     await sink.WriteAsync(rec, ct).ConfigureAwait(false);
                  }
               },
               ct);
         }

         var readerTask = Task.Run(
            async () =>
            {
               barrier.Signal();
               barrier.Wait(ct);

               for (var i = 0; i < 10; i++)
               {
                  var count = await sink.CountAsync(new AuditQuery(), ct).ConfigureAwait(false);
                  await Assert.That(count).IsGreaterThanOrEqualTo(0);

                  await foreach (var _ in sink.QueryAsync(new AuditQuery { Limit = 5 }, ct).ConfigureAwait(false))
                  {
                  }
               }
            },
            ct);

         var flusherTask = Task.Run(
            async () =>
            {
               barrier.Signal();
               barrier.Wait(ct);

               for (var i = 0; i < 10; i++)
               {
                  await sink.FlushAsync(ct).ConfigureAwait(false);
               }
            },
            ct);

         await Task.WhenAll([.. writerTasks, readerTask, flusherTask]);
         await sink.FlushAsync(ct);

         var totalExpected = writerCount * perWriter;
         await Assert.That(await sink.CountAsync(new AuditQuery(), ct)).IsEqualTo(totalExpected);

         var files = sink.GetLogFiles();
         await sink.DisposeAsync();

         var totalJsonLines = 0;

         for (var f = 0; f < files.Count; f++)
         {
            var lines = await File.ReadAllLinesAsync(files[f], ct);

            for (var l = 0; l < lines.Length; l++)
            {
               if (string.IsNullOrWhiteSpace(lines[l]))
               {
                  continue;
               }

               using var doc = JsonDocument.Parse(lines[l]);
               await Assert.That(doc.RootElement.ValueKind).IsEqualTo(JsonValueKind.Object);
               totalJsonLines++;
            }
         }

         await Assert.That(totalJsonLines).IsEqualTo(totalExpected);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   private static async Task<List<AuditRecord>> ReadAllAscendingAsync(FileAuditSink sink)
   {
      var list = new List<AuditRecord>();

      await foreach (var record in sink.QueryAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      }))
      {
         list.Add(record);
      }

      return list;
   }

   private static string CreateTempDir()
      => Path.Combine(Path.GetTempPath(), "beskar-audit-sinks-" + Guid.NewGuid().ToString("N"));

   private static void CleanupTempDir(string path)
   {
      if (Directory.Exists(path))
      {
         Directory.Delete(path, recursive: true);
      }
   }
}
