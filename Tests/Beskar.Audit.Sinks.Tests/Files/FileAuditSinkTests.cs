using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Files;

public sealed class FileAuditSinkTests
{
   [Test]
   public async Task FileSinkRollsSegmentsQueriesAcrossFilesSkipsCorruptLinesVerifiesChainAndPurges()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-file-test-" + Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(tempDir);

      try
      {
         var clock = new DeterministicTimeProvider();
         var hasher = Sha256AuditHasher.Instance;
         var t0 = clock.GetUtcNow();

         await Assert.That(() => new FileAuditSink(new FileAuditSinkOptions { DirectoryPath = "   " }))
            .Throws<ArgumentException>();

         await using var sink = new FileAuditSink(
            new FileAuditSinkOptions
            {
               DirectoryPath = tempDir,
               FilePrefix = "testlog",
               MaxFileSizeBytes = 250,
               FlushImmediately = false
            },
            hasher);

         var d1 = TestRecordFactory.Create(t0, eventCode: "guild.create", severity: AuditSeverity.Info, message: "first record");
         var h1 = hasher.ComputeRecordHash(d1, AuditSequenceNumber.First, AuditHash.Genesis);
         var r1 = d1.WithChainStamp(AuditSequenceNumber.First, AuditHash.Genesis, h1);

         var d2 = TestRecordFactory.Create(t0.AddDays(5), eventCode: "guild.update", severity: AuditSeverity.Security, message: "second record");
         var h2 = hasher.ComputeRecordHash(d2, new AuditSequenceNumber(2), h1);
         var r2 = d2.WithChainStamp(new AuditSequenceNumber(2), h1, h2);

         var d3 = TestRecordFactory.Create(t0.AddDays(5).AddSeconds(1), eventCode: "guild.close", severity: AuditSeverity.Security, message: new string('a', 700));
         var h3 = hasher.ComputeRecordHash(d3, new AuditSequenceNumber(3), h2);
         var r3 = d3.WithChainStamp(new AuditSequenceNumber(3), h2, h3);

         await sink.WriteAsync(r1);
         await sink.WriteBatchAsync([]);
         await sink.WriteBatchAsync([r2, r3]);
         await sink.FlushAsync();

         var files = sink.GetLogFiles();
         await Assert.That(files.Count).IsGreaterThanOrEqualTo(2);

         var cleanVerification = await sink.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));
         await Assert.That(cleanVerification.IsValid).IsTrue();
         await Assert.That(cleanVerification.VerifiedCount).IsEqualTo(3);

         await File.AppendAllTextAsync(files[0], "\nnot-valid-json\n{}\n");

         await Assert.That(await sink.CountAsync(new AuditQuery())).IsEqualTo(3);

         var page = await sink.QueryPageAsync(new AuditQuery
         {
            SortDirection = AuditSortDirection.Ascending,
            Limit = 2
         });

         await Assert.That(page.Items.Count).IsEqualTo(2);
         await Assert.That(page.HasMore).IsTrue();

         var corruptVerification = await sink.VerifyChainAsync(new AuditScopeKey("guild", "g-1"));
         await Assert.That(corruptVerification.IsValid).IsFalse();
         await Assert.That(corruptVerification.FailureReason).IsEqualTo(AuditChainFailureReason.HashMismatch);

         var retention = new AuditRetentionPolicy
         {
            DefaultRetention = TimeSpan.FromDays(2)
         };

         retention.SeverityRetention[AuditSeverity.Info] = TimeSpan.FromDays(2);
         retention.SeverityRetention[AuditSeverity.Security] = TimeSpan.FromDays(365);

         var purged = await sink.PurgeExpiredAsync(retention, nowUtc: t0.AddDays(6));
         await Assert.That(purged).IsEqualTo(1);
         await Assert.That(await sink.CountAsync(new AuditQuery())).IsEqualTo(2);

         var remainingFiles = sink.GetLogFiles();
         await sink.DeleteFilesAsync([]);
         await sink.DeleteFilesAsync(remainingFiles);
         await Assert.That(sink.GetLogFiles().Count).IsEqualTo(0);

         await sink.DisposeAsync();
         await sink.DisposeAsync();
         await sink.FlushAsync();

         await Assert.That(async () => await sink.WriteAsync(r1)).Throws<ObjectDisposedException>();
         await Assert.That(async () => await sink.WriteBatchAsync([r1])).Throws<ObjectDisposedException>();

         using var syncSink = new FileAuditSink(tempDir, filePrefix: "sync");
         await syncSink.WriteAsync(r1);
         syncSink.Dispose();
         syncSink.Dispose();
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }
}
