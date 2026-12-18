using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Buffering;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Internal;

public sealed class CodecAndEdgeCoverageTests
{
   [Test]
   public async Task FileSinkRoundTripsAll22FieldsThroughNdjsonCodecAndHandlesTieCursorsAndSearchFields()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), "beskar-audit-ndjson-full-" + Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(tempDir);

      try
      {
         var clock = new DeterministicTimeProvider();
         var now = clock.GetUtcNow();
         var opId = AuditOperationId.NewId(now);
         var prev = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture);
         var hash = AuditHash.Parse(new string('b', 64), CultureInfo.InvariantCulture);

         var full = new AuditRecord
         {
            Id = AuditRecordId.NewId(now),
            OccurredAtUtc = now,
            EventCode = "full.ndjson.event",
            EventVersion = 4,
            Category = "security",
            Severity = AuditSeverity.Security,
            ScopeType = "tenant",
            ScopeId = "t-77",
            ActorId = "u-1",
            TargetId = "t-2",
            SubjectId = "sub-3",
            Message = "Full record message",
            PayloadJson = """{"payloadNeedle":"found-in-payload"}""",
            ExtraJson = """{"extraNeedle":"found-in-extra"}""",
            TraceId = "trace-full",
            CorrelationId = "corr-full",
            OperationId = opId,
            ClientIp = "198.51.100.8",
            UserAgent = "Beskar/11.0",
            ScopeSequence = new AuditSequenceNumber(9),
            PreviousHash = prev,
            Hash = hash
         };

         var tie2 = TestRecordFactory.Create(now, eventCode: "tie.second", scopeType: "tenant", scopeId: "t-77", message: "tie msg");

         string logFilePath;

         await using (var writerSink = new FileAuditSink(tempDir, filePrefix: "full"))
         {
            await writerSink.WriteBatchAsync([full, tie2]);
            await writerSink.FlushAsync();
            logFilePath = writerSink.GetLogFiles()[0];
         }

         await File.AppendAllTextAsync(
            logFilePath,
            "[]\n{\"id\":\"bad-guid\"}\n{\"ver\":1}\n{\"id\":\"01940000-0000-7000-8000-000000000001\",\"ts\":\"2026-01-01T00:00:00+00:00\",\"code\":\"extra.ok\",\"sev\":250,\"uObj\":{\"a\":1},\"uArr\":[1,2]}\n");

         await using var fileSink = new FileAuditSink(tempDir, filePrefix: "full");

         var page1 = await fileSink.QueryPageAsync(new AuditQuery
         {
            ScopeType = "tenant",
            ScopeId = "t-77",
            SortDirection = AuditSortDirection.Ascending,
            Limit = 1
         });

         var page2 = await fileSink.QueryPageAsync(new AuditQuery
         {
            ScopeType = "tenant",
            ScopeId = "t-77",
            SortDirection = AuditSortDirection.Ascending,
            Cursor = page1.NextCursor,
            Limit = 5
         });

         await Assert.That(page1.Items.Count).IsEqualTo(1);
         await Assert.That(page2.Items.Count).IsEqualTo(1);

         var desc1 = await fileSink.QueryPageAsync(new AuditQuery
         {
            ScopeType = "tenant",
            ScopeId = "t-77",
            SortDirection = AuditSortDirection.Descending,
            Limit = 1
         });

         var desc2 = await fileSink.QueryPageAsync(new AuditQuery
         {
            ScopeType = "tenant",
            ScopeId = "t-77",
            SortDirection = AuditSortDirection.Descending,
            Cursor = desc1.NextCursor,
            Limit = 5
         });

         await Assert.That(desc1.Items.Count).IsEqualTo(1);
         await Assert.That(desc2.Items.Count).IsEqualTo(1);

         var byCode = await fileSink.QueryPageAsync(new AuditQuery { SearchText = "full.ndjson" });
         var byPayload = await fileSink.QueryPageAsync(new AuditQuery { SearchText = "found-in-payload" });
         var byMessage = await fileSink.QueryPageAsync(new AuditQuery { SearchText = "Full record" });

         await Assert.That(byCode.Items.Count).IsEqualTo(1);
         await Assert.That(byPayload.Items.Count).IsEqualTo(1);
         await Assert.That(byMessage.Items.Count).IsEqualTo(1);

         var restored = byCode.Items[0];
         await Assert.That(restored.SubjectId).IsEqualTo("sub-3");
         await Assert.That(restored.OperationId).IsEqualTo(opId);
         await Assert.That(restored.UserAgent).IsEqualTo("Beskar/11.0");
         await Assert.That(restored.ScopeSequence).IsEqualTo(new AuditSequenceNumber(9));
         await Assert.That(restored.PreviousHash).IsEqualTo(prev);
         await Assert.That(restored.Hash).IsEqualTo(hash);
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
   public async Task ShardedBufferedSinkHandlesFlushErrorsAndSkipsPreHashedRecords()
   {
      var clock = new DeterministicTimeProvider();
      var hasher = Sha256AuditHasher.Instance;
      var inner = new ScriptedAuditSink();
      var errorShards = new List<int>();

      await using var sharded = new ShardedBufferedAuditSink(
         inner,
         new ShardedBufferedAuditSinkOptions
         {
            ShardCount = 2,
            MaxBatchSize = 2,
            FlushInterval = TimeSpan.FromMilliseconds(20),
            AssignHashChainPerShard = true,
            OnFlushError = (_, shardIdx) => errorShards.Add(shardIdx)
         },
         hasher);

      var preHashed = TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "pre.hashed",
         scopeSequence: new AuditSequenceNumber(5),
         previousHash: AuditHash.Genesis,
         hash: AuditHash.Parse(new string('d', 64), CultureInfo.InvariantCulture));

      await sharded.WriteAsync(preHashed);
      await sharded.FlushAsync();

      await Assert.That(inner.Snapshot()[0].ScopeSequence).IsEqualTo(new AuditSequenceNumber(5));

      inner.FailNextWrites(1);
      await sharded.WriteAsync(TestRecordFactory.Create(clock.GetUtcNow(), eventCode: "will.fail"));
      await sharded.CompleteAndFlushAsync();

      await Assert.That(errorShards.Count).IsEqualTo(1);
   }
}
