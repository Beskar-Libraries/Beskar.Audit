using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Export;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Export;

public sealed class ExportAndCodecTests
{
   [Test]
   public async Task AuditRecordJsonCodecRoundTripsAllFieldsAndRejectsMalformedInput()
   {
      var clock = new DeterministicTimeProvider();
      var now = clock.GetUtcNow();
      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(now),
         OccurredAtUtc = now,
         EventCode = "billing.charge",
         EventVersion = 3,
         Category = "billing",
         Severity = AuditSeverity.Security,
         ScopeType = "tenant",
         ScopeId = "t-42",
         ActorId = "u-1",
         TargetId = "inv-9",
         SubjectId = "sub-9",
         Message = "Charged \"quote\" \\ line",
         PayloadJson = """{"amount":123.45}""",
         ExtraJson = """{"region":"eu"}""",
         TraceId = "trace-abc",
         CorrelationId = "corr-xyz",
         OperationId = AuditOperationId.NewId(now),
         ClientIp = "203.0.113.5",
         UserAgent = "Beskar/1.0",
         ScopeSequence = new AuditSequenceNumber(7),
         PreviousHash = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture),
         Hash = AuditHash.Parse(new string('b', 64), CultureInfo.InvariantCulture)
      };

      var line = AuditRecordJsonCodec.SerializeLine(record);
      await Assert.That(line[^1]).IsEqualTo((byte)'\n');

      var parsedOk = AuditRecordJsonCodec.TryDeserializeLine(line.AsSpan(0, line.Length - 1), out var roundTripped);

      await Assert.That(parsedOk).IsTrue();
      await Assert.That(roundTripped).IsNotNull();
      await Assert.That(roundTripped!.Id).IsEqualTo(record.Id);
      await Assert.That(roundTripped.EventCode).IsEqualTo("billing.charge");
      await Assert.That(roundTripped.EventVersion).IsEqualTo(3);
      await Assert.That(roundTripped.Severity).IsEqualTo(AuditSeverity.Security);
      await Assert.That(roundTripped.SubjectId).IsEqualTo("sub-9");
      await Assert.That(roundTripped.OperationId).IsEqualTo(record.OperationId);
      await Assert.That(roundTripped.UserAgent).IsEqualTo("Beskar/1.0");
      await Assert.That(roundTripped.ScopeSequence).IsEqualTo(new AuditSequenceNumber(7));
      await Assert.That(roundTripped.PreviousHash).IsEqualTo(record.PreviousHash);
      await Assert.That(roundTripped.Hash).IsEqualTo(record.Hash);

      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine([], out _)).IsFalse();
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine("[]"u8, out _)).IsFalse();
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine("{\"id\":\"bad\"}"u8, out _)).IsFalse();
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine("{\"ver\":1}"u8, out _)).IsFalse();
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine("{unclosed"u8, out _)).IsFalse();

      var unknownFieldsLine = """{"id":"01940000-0000-7000-8000-000000000001","ts":"2026-01-01T00:00:00+00:00","code":"ok","sev":250,"extraObj":{"a":1},"extraArr":[1,2]}"""u8;
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine(unknownFieldsLine, out var tolerated)).IsTrue();
      await Assert.That(tolerated!.Severity).IsEqualTo(AuditSeverity.Info);
   }

   [Test]
   public async Task ExporterProducesValidNdjsonFormulaSafeCsvAndEscapedCef()
   {
      var clock = new DeterministicTimeProvider();
      var sink = new InMemoryAuditSink(hasher: Sha256AuditHasher.Instance);

      await sink.WriteAsync(new AuditRecord
      {
         Id = AuditRecordId.NewId(clock.GetUtcNow()),
         OccurredAtUtc = clock.GetUtcNow(),
         EventCode = "sec|pipe\\code",
         EventVersion = 1,
         Category = "security=cat",
         Severity = AuditSeverity.Security,
         ScopeType = "guild",
         ScopeId = "g-1",
         ActorId = "=CMD('calc')",
         TargetId = "user, \"quoted\"\nline",
         Message = "Msg|pipe\\slash\r\nend",
         PayloadJson = """{"k":"a=b\nc"}""",
         TraceId = "+1+2",
         ClientIp = "198.51.100.1"
      });

      using var ndjsonStream = new MemoryStream();
      await AuditExporter.ExportAsync(sink.QueryAsync(new AuditQuery()), ndjsonStream, new AuditExportOptions { Format = AuditExportFormat.Ndjson });
      var ndjsonText = Encoding.UTF8.GetString(ndjsonStream.ToArray()).TrimEnd('\n');
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine(Encoding.UTF8.GetBytes(ndjsonText), out var decoded)).IsTrue();
      await Assert.That(decoded!.EventCode).IsEqualTo("sec|pipe\\code");

      using var safeCsvStream = new MemoryStream();
      await AuditExporter.ExportAsync(
         sink.QueryAsync(new AuditQuery()),
         safeCsvStream,
         new AuditExportOptions
         {
            Format = AuditExportFormat.Csv,
            NeutralizeCsvFormulaInjection = true,
            MessageFormatter = static _ => "@SUM(A1:A2)"
         });

      var safeCsv = Encoding.UTF8.GetString(safeCsvStream.ToArray());
      await Assert.That(safeCsv).Contains("\"'=CMD('calc')\"");
      await Assert.That(safeCsv).Contains("\"'+1+2\"");
      await Assert.That(safeCsv).Contains("\"'@SUM(A1:A2)\"");
      await Assert.That(safeCsv).Contains("\"user, \"\"quoted\"\"\nline\"");

      using var rawCsvStream = new MemoryStream();
      await AuditExporter.ExportAsync(
         sink.QueryAsync(new AuditQuery()),
         rawCsvStream,
         new AuditExportOptions
         {
            Format = AuditExportFormat.Csv,
            NeutralizeCsvFormulaInjection = false
         });

      var rawCsv = Encoding.UTF8.GetString(rawCsvStream.ToArray());
      await Assert.That(rawCsv).Contains(",=CMD('calc'),");

      using var cefStream = new MemoryStream();
      await AuditExporter.ExportAsync(
         sink.QueryAsync(new AuditQuery()),
         cefStream,
         new AuditExportOptions
         {
            Format = AuditExportFormat.Cef,
            DeviceVendor = "Beskar|Co",
            DeviceProduct = "Audit\\Core",
            DeviceVersion = "11.0"
         });

      var cef = Encoding.UTF8.GetString(cefStream.ToArray());
      await Assert.That(cef).StartsWith("CEF:0|Beskar\\|Co|Audit\\\\Core|11.0|sec\\|pipe\\\\code|Msg\\|pipe\\\\slash  end|10|");
      await Assert.That(cef).Contains("cat=security\\=cat");
      await Assert.That(cef).Contains("cs2={\"k\":\"a\\=b\\\\nc\"}");
      await Assert.That(cef).Contains("duser=user, \"quoted\"\\nline");
   }
}
