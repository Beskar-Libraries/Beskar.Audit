using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Files;
using Beskar.Audit.Sinks.Tests.Helpers;

namespace Beskar.Audit.Sinks.Tests.Internal;

public sealed class AuditNdjsonCodecTests
{
   [Test]
   public async Task SpecialCharactersControlCharsAndMultiByteEmojiStayOnSingleNdjsonLineAndRoundTrip()
   {
      var tempDir = CreateTempDir();

      try
      {
         var clock = new DeterministicTimeProvider();
         var trickyMessage = "Line1\nLine2\r\nQuote:\"Slash:\\Tab:\tCtrl:\u0001\u001fEmoji:🚀🔐CJK:監査ログ";
         var trickyPayload = """{"text":"a\nb\r\nc\"d\\e","emoji":"🚀🔐","cjk":"監査"}""";
         var trickyExtra = """{"note":"line1\nline2","quote":"\""}""";
         var trickyUa = "Agent/1.0\t\"quoted\"\\path\nnewline 🚀";

         var original = new AuditRecord
         {
            Id = AuditRecordId.NewId(clock.GetUtcNow()),
            OccurredAtUtc = clock.GetUtcNow(),
            EventCode = "codec.special",
            EventVersion = 2,
            Category = "unicode",
            Severity = AuditSeverity.Notice,
            Message = trickyMessage,
            PayloadJson = trickyPayload,
            ExtraJson = trickyExtra,
            UserAgent = trickyUa
         };

         string segmentPath;

         await using (var writerSink = new FileAuditSink(tempDir, filePrefix: "special"))
         {
            await writerSink.WriteAsync(original);
            await writerSink.FlushAsync();
            segmentPath = writerSink.GetLogFiles()[0];
         }

         var rawBytes = await File.ReadAllBytesAsync(segmentPath);
         var newlineCount = rawBytes.Count(static b => b == (byte)'\n');

         await Assert.That(newlineCount).IsEqualTo(1);
         await Assert.That(rawBytes[^1]).IsEqualTo((byte)'\n');

         await using var readerSink = new FileAuditSink(tempDir, filePrefix: "special");
         var records = await ReadAllAsync(readerSink);

         await Assert.That(records.Count).IsEqualTo(1);
         await Assert.That(records[0].Message).IsEqualTo(trickyMessage);
         await Assert.That(records[0].PayloadJson).IsEqualTo(trickyPayload);
         await Assert.That(records[0].ExtraJson).IsEqualTo(trickyExtra);
         await Assert.That(records[0].UserAgent).IsEqualTo(trickyUa);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task All22FieldsRoundTripIdenticallyThroughNdjsonCodec()
   {
      var tempDir = CreateTempDir();

      try
      {
         var now = new DateTimeOffset(2026, 7, 20, 14, 25, 36, 789, TimeSpan.Zero);
         var id = AuditRecordId.NewId(now);
         var opId = AuditOperationId.NewId(now);
         var prevHash = AuditHash.Parse(new string('1', 64), CultureInfo.InvariantCulture);
         var hash = AuditHash.Parse(new string('e', 64), CultureInfo.InvariantCulture);

         var expected = new AuditRecord
         {
            Id = id,
            OccurredAtUtc = now,
            EventCode = "all.fields.event",
            EventVersion = 7,
            Category = "compliance",
            Severity = AuditSeverity.Critical,
            ScopeType = "tenant",
            ScopeId = "t-900",
            ActorId = "actor-42",
            TargetId = "target-99",
            SubjectId = "subject-77",
            Message = "All 22 properties set",
            PayloadJson = """{"amount":42,"currency":"EUR"}""",
            ExtraJson = """{"region":"eu-central-1"}""",
            TraceId = "0af7651916cd43dd8448eb211c80319c",
            CorrelationId = "corr-9988",
            OperationId = opId,
            ClientIp = "2001:db8::1",
            UserAgent = "BeskarClient/11.0",
            ScopeSequence = new AuditSequenceNumber(12345),
            PreviousHash = prevHash,
            Hash = hash
         };

         await using var sink = new FileAuditSink(tempDir, filePrefix: "all22");
         await sink.WriteAsync(expected);

         var records = await ReadAllAsync(sink);
         await Assert.That(records.Count).IsEqualTo(1);

         var actual = records[0];

         await Assert.That(actual.Id).IsEqualTo(expected.Id);
         await Assert.That(actual.OccurredAtUtc).IsEqualTo(expected.OccurredAtUtc);
         await Assert.That(actual.EventCode).IsEqualTo(expected.EventCode);
         await Assert.That(actual.EventVersion).IsEqualTo(expected.EventVersion);
         await Assert.That(actual.Category).IsEqualTo(expected.Category);
         await Assert.That(actual.Severity).IsEqualTo(expected.Severity);
         await Assert.That(actual.ScopeType).IsEqualTo(expected.ScopeType);
         await Assert.That(actual.ScopeId).IsEqualTo(expected.ScopeId);
         await Assert.That(actual.ActorId).IsEqualTo(expected.ActorId);
         await Assert.That(actual.TargetId).IsEqualTo(expected.TargetId);
         await Assert.That(actual.SubjectId).IsEqualTo(expected.SubjectId);
         await Assert.That(actual.Message).IsEqualTo(expected.Message);
         await Assert.That(actual.PayloadJson).IsEqualTo(expected.PayloadJson);
         await Assert.That(actual.ExtraJson).IsEqualTo(expected.ExtraJson);
         await Assert.That(actual.TraceId).IsEqualTo(expected.TraceId);
         await Assert.That(actual.CorrelationId).IsEqualTo(expected.CorrelationId);
         await Assert.That(actual.OperationId).IsEqualTo(expected.OperationId);
         await Assert.That(actual.ClientIp).IsEqualTo(expected.ClientIp);
         await Assert.That(actual.UserAgent).IsEqualTo(expected.UserAgent);
         await Assert.That(actual.ScopeSequence).IsEqualTo(expected.ScopeSequence);
         await Assert.That(actual.PreviousHash).IsEqualTo(expected.PreviousHash);
         await Assert.That(actual.Hash).IsEqualTo(expected.Hash);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   [Test]
   public async Task MinimalRecordLinePopulatesExpectedDefaults()
   {
      var records = await ParseSingleLineAsync("""{"code":"minimal.only"}""");

      await Assert.That(records.Count).IsEqualTo(1);

      var record = records[0];

      await Assert.That(record.Id).IsEqualTo(AuditRecordId.Empty);
      await Assert.That(record.OccurredAtUtc).IsEqualTo(default(DateTimeOffset));
      await Assert.That(record.EventCode).IsEqualTo("minimal.only");
      await Assert.That(record.EventVersion).IsEqualTo(1);
      await Assert.That(record.Category).IsEqualTo(string.Empty);
      await Assert.That(record.Severity).IsEqualTo(AuditSeverity.Info);
      await Assert.That(record.ScopeType).IsNull();
      await Assert.That(record.ScopeId).IsNull();
      await Assert.That(record.ActorId).IsNull();
      await Assert.That(record.TargetId).IsNull();
      await Assert.That(record.SubjectId).IsNull();
      await Assert.That(record.Message).IsNull();
      await Assert.That(record.PayloadJson).IsEqualTo("{}");
      await Assert.That(record.ExtraJson).IsNull();
      await Assert.That(record.TraceId).IsNull();
      await Assert.That(record.CorrelationId).IsNull();
      await Assert.That(record.OperationId).IsNull();
      await Assert.That(record.ClientIp).IsNull();
      await Assert.That(record.UserAgent).IsNull();
      await Assert.That(record.ScopeSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(record.PreviousHash).IsEqualTo(AuditHash.Empty);
      await Assert.That(record.Hash).IsEqualTo(AuditHash.Empty);
   }

   [Test]
   public async Task ExplicitNullOptionalFieldsDeserializeCleanly()
   {
      var line = """{"code":"nulls.ok","cat":null,"st":null,"si":null,"act":null,"tgt":null,"sub":null,"msg":null,"pl":null,"ex":null,"tr":null,"cor":null,"op":null,"ip":null,"ua":null,"ph":null,"h":null}""";
      var records = await ParseSingleLineAsync(line);

      await Assert.That(records.Count).IsEqualTo(1);

      var record = records[0];

      await Assert.That(record.Category).IsEqualTo(string.Empty);
      await Assert.That(record.PayloadJson).IsEqualTo("{}");
      await Assert.That(record.OperationId).IsNull();
      await Assert.That(record.PreviousHash).IsEqualTo(AuditHash.Empty);
      await Assert.That(record.Hash).IsEqualTo(AuditHash.Empty);
   }

   [Test]
   public async Task UnknownNestedObjectsArraysPrimitivesAndUndefinedSeverityFallbackToInfo()
   {
      var line = """{"code":"compat.future","sev":250,"unknownNum":42,"unknownBool":true,"unknownStr":"x","unknownObj":{"nested":[1,{"k":"v"}]},"unknownArr":[{"a":1},[2,3]]}""";
      var records = await ParseSingleLineAsync(line);

      await Assert.That(records.Count).IsEqualTo(1);
      await Assert.That(records[0].EventCode).IsEqualTo("compat.future");
      await Assert.That(records[0].Severity).IsEqualTo(AuditSeverity.Info);
   }

   [Test]
   public async Task RejectsTrailingGarbageAndConcatenatedObjectsAfterClosingBrace()
   {
      string[] badLines =
      [
         """{"code":"a"} trailing""",
         """{"code":"a"}{"code":"b"}""",
         """{"code":"a"},"""
      ];

      for (var i = 0; i < badLines.Length; i++)
      {
         var records = await ParseSingleLineAsync(badLines[i]);
         await Assert.That(records.Count).IsEqualTo(0);
      }
   }

   [Test]
   public async Task RejectsNegativeAndNonIntegerScopeSequence()
   {
      string[] badLines =
      [
         """{"code":"a","seq":-1}""",
         """{"code":"a","seq":"1"}""",
         """{"code":"a","seq":1.5}""",
         """{"code":"a","seq":null}"""
      ];

      for (var i = 0; i < badLines.Length; i++)
      {
         var records = await ParseSingleLineAsync(badLines[i]);
         await Assert.That(records.Count).IsEqualTo(0);
      }
   }

   [Test]
   public async Task RejectsInvalidPreviousHashAndHashValues()
   {
      string[] badLines =
      [
         """{"code":"a","ph":"not-hex"}""",
         """{"code":"a","ph":"abcd"}""",
         """{"code":"a","ph":123}""",
         """{"code":"a","h":"not-hex"}""",
         """{"code":"a","h":"zzzz"}""",
         """{"code":"a","h":true}"""
      ];

      for (var i = 0; i < badLines.Length; i++)
      {
         var records = await ParseSingleLineAsync(badLines[i]);
         await Assert.That(records.Count).IsEqualTo(0);
      }
   }

   [Test]
   public async Task RejectsInvalidOperationIdValuesWhileAcceptingValidGuid()
   {
      var validGuid = Guid.CreateVersion7();
      var validLine = string.Create(CultureInfo.InvariantCulture, $"{{\"code\":\"op.ok\",\"op\":\"{validGuid:D}\"}}");
      var validRecords = await ParseSingleLineAsync(validLine);

      await Assert.That(validRecords.Count).IsEqualTo(1);
      await Assert.That(validRecords[0].OperationId).IsEqualTo(new AuditOperationId(validGuid));

      string[] badLines =
      [
         """{"code":"op.bad","op":"not-a-guid"}""",
         """{"code":"op.bad","op":123}""",
         """{"code":"op.bad","op":[]}"""
      ];

      for (var i = 0; i < badLines.Length; i++)
      {
         var records = await ParseSingleLineAsync(badLines[i]);
         await Assert.That(records.Count).IsEqualTo(0);
      }
   }

   [Test]
   public async Task RejectsWrongTokenTypesForOptionalStringFields()
   {
      string[] badLines =
      [
         """{"code":"a","cat":123}""",
         """{"code":"a","st":123}""",
         """{"code":"a","si":true}""",
         """{"code":"a","act":1}""",
         """{"code":"a","tgt":false}""",
         """{"code":"a","sub":[]}""",
         """{"code":"a","msg":{}}""",
         """{"code":"a","pl":{}}""",
         """{"code":"a","ex":42}""",
         """{"code":"a","tr":1}""",
         """{"code":"a","cor":true}""",
         """{"code":"a","ip":1234}""",
         """{"code":"a","ua":false}"""
      ];

      for (var i = 0; i < badLines.Length; i++)
      {
         var records = await ParseSingleLineAsync(badLines[i]);
         await Assert.That(records.Count).IsEqualTo(0);
      }
   }

   [Test]
   public async Task RejectsInvalidIdTimestampVersionSeverityAndEmptyEventCode()
   {
      string[] badLines =
      [
         """{"code":"a","id":123}""",
         """{"code":"a","id":"not-a-guid"}""",
         """{"code":"a","ts":"not-a-timestamp"}""",
         """{"code":"a","ts":1700000000}""",
         """{"code":"a","ver":"1"}""",
         """{"code":"a","ver":1.5}""",
         """{"code":"a","sev":"info"}""",
         """{"code":"a","sev":300}""",
         """{"code":"a","sev":-1}""",
         """{"code":""}""",
         """{"code":null}""",
         """{"ver":1}"""
      ];

      for (var i = 0; i < badLines.Length; i++)
      {
         var records = await ParseSingleLineAsync(badLines[i]);
         await Assert.That(records.Count).IsEqualTo(0);
      }
   }

   [Test]
   public async Task RejectsTruncatedUnknownPropertiesAndNonObjectRoots()
   {
      string[] badLines =
      [
         """{"code":"a","uObj":{"k":""",
         """{"code":"a","uArr":[1,2""",
         """{"code":"a","uStr":""",
         "\"just-a-string\"",
         "12345",
         "true",
         "null",
         "[1,2,3]"
      ];

      for (var i = 0; i < badLines.Length; i++)
      {
         var records = await ParseSingleLineAsync(badLines[i]);
         await Assert.That(records.Count).IsEqualTo(0);
      }
   }

   private static async Task<List<AuditRecord>> ParseSingleLineAsync(string rawJsonLine)
   {
      var tempDir = CreateTempDir();

      try
      {
         Directory.CreateDirectory(tempDir);
         var filePath = Path.Combine(tempDir, "codec-20260101-000000-000-00000001.ndjson");
         await File.WriteAllTextAsync(filePath, rawJsonLine + "\n", Encoding.UTF8);

         await using var sink = new FileAuditSink(tempDir, filePrefix: "codec");
         return await ReadAllAsync(sink);
      }
      finally
      {
         CleanupTempDir(tempDir);
      }
   }

   private static async Task<List<AuditRecord>> ReadAllAsync(FileAuditSink sink)
   {
      var records = new List<AuditRecord>();

      await foreach (var record in sink.QueryAsync(new AuditQuery
      {
         SortDirection = AuditSortDirection.Ascending,
         Limit = 0
      }))
      {
         records.Add(record);
      }

      return records;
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
