using System.Buffers;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Export;

namespace Beskar.Audit.Tests.Export;

public sealed class AuditExporterAndCodecEdgeTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);

   private static AuditRecord CreateRecord(
      int index = 0,
      AuditSeverity severity = AuditSeverity.Info,
      string? message = "ok",
      string eventCode = "exp.ev")
      => new()
      {
         Id = AuditRecordId.NewId(BaseTime.AddSeconds(index)),
         OccurredAtUtc = BaseTime.AddSeconds(index),
         EventCode = eventCode,
         EventVersion = 1,
         Category = "exp",
         Severity = severity,
         ScopeType = "tenant",
         ScopeId = "t-1",
         ActorId = "u-1",
         TargetId = "d-1",
         Message = message,
         PayloadJson = "{\"k\":\"v\"}"
      };

   private static async IAsyncEnumerable<AuditRecord> ToAsync(
      IEnumerable<AuditRecord> items,
      [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
   {
      foreach (var item in items)
      {
         ct.ThrowIfCancellationRequested();
         yield return item;
      }

      await Task.CompletedTask;
   }

   [Test]
   public async Task CsvExportNeutralizesAllFormulaTriggersAndLeavesWhitespaceOnlyUnprefixed()
   {
      AuditRecord[] records =
      [
         CreateRecord(1, message: "-1+2"),
         CreateRecord(2, message: "|cmd"),
         CreateRecord(3, message: "\ttab-start"),
         CreateRecord(4, message: "\rcr-start"),
         CreateRecord(5, message: "   +SUM(A1:A2)"),
         CreateRecord(6, message: "   "),
         CreateRecord(7, message: new string('A', 300) + ",\"quoted\"")
      ];

      using var stream = new MemoryStream();
      await AuditExporter.ExportCsvAsync(ToAsync(records), stream, neutralizeFormulaInjection: true);

      var raw = stream.ToArray();
      await Assert.That(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF).IsFalse();
      await Assert.That(stream.CanWrite).IsTrue();

      var csv = Encoding.UTF8.GetString(raw);

      await Assert.That(csv).Contains("\"'-1+2\"");
      await Assert.That(csv).Contains("\"'|cmd\"");
      await Assert.That(csv).Contains("\"'\ttab-start\"");
      await Assert.That(csv).Contains("\"'\rcr-start\"");
      await Assert.That(csv).Contains("\"'   +SUM(A1:A2)\"");
      await Assert.That(csv).Contains(",   ,");
      await Assert.That(csv).Contains($"\"{new string('A', 300)},\"\"quoted\"\"\"");
   }

   [Test]
   public async Task CsvExportAppliesMessageFormatterAndAllowsDisablingFormulaNeutralization()
   {
      var record = CreateRecord(1, message: "=1+1");

      using var disabledStream = new MemoryStream();
      await AuditExporter.ExportCsvAsync(ToAsync([record]), disabledStream, neutralizeFormulaInjection: false);
      var disabledCsv = Encoding.UTF8.GetString(disabledStream.ToArray());

      await Assert.That(disabledCsv).Contains(",=1+1,");
      await Assert.That(disabledCsv).DoesNotContain("\"'=1+1\"");

      using var formattedStream = new MemoryStream();
      await AuditExporter.ExportCsvAsync(
         ToAsync([record]),
         formattedStream,
         neutralizeFormulaInjection: true,
         messageFormatter: static _ => "Localized Message");
      var formattedCsv = Encoding.UTF8.GetString(formattedStream.ToArray());

      await Assert.That(formattedCsv).Contains(",Localized Message,");
   }

   [Test]
   public async Task CefExportMapsAllSixSeveritiesAndUnknownSeverity()
   {
      AuditRecord[] records =
      [
         CreateRecord(0, AuditSeverity.Trace, "m0"),
         CreateRecord(1, AuditSeverity.Info, "m1"),
         CreateRecord(2, AuditSeverity.Notice, "m2"),
         CreateRecord(3, AuditSeverity.Warning, "m3"),
         CreateRecord(4, AuditSeverity.Critical, "m4"),
         CreateRecord(5, AuditSeverity.Security, "m5"),
         CreateRecord(6, (AuditSeverity)250, "m6")
      ];

      using var stream = new MemoryStream();
      await AuditExporter.ExportCefAsync(ToAsync(records), stream);

      var lines = Encoding.UTF8.GetString(stream.ToArray())
         .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

      await Assert.That(lines.Length).IsEqualTo(7);
      await Assert.That(lines[0]).Contains("|m0|1|");
      await Assert.That(lines[1]).Contains("|m1|3|");
      await Assert.That(lines[2]).Contains("|m2|5|");
      await Assert.That(lines[3]).Contains("|m3|7|");
      await Assert.That(lines[4]).Contains("|m4|9|");
      await Assert.That(lines[5]).Contains("|m5|10|");
      await Assert.That(lines[6]).Contains("|m6|3|");
   }

   [Test]
   public async Task CefExportAppliesMessageFormatterFallsBackToEventCodeAndEscapesHeaderAndExtensions()
   {
      var nullMessageRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "sec|ev\\1",
         EventVersion = 1,
         Category = "a=b\\c\nd\re",
         Severity = AuditSeverity.Warning,
         Message = null,
         PayloadJson = "{\"a\":\"b=c\"}"
      };

      using var stream1 = new MemoryStream();
      await AuditExporter.ExportCefAsync(ToAsync([nullMessageRecord]), stream1, deviceVendor: "V|1", deviceProduct: "P\\2", deviceVersion: "1\n0");
      var cef1 = Encoding.UTF8.GetString(stream1.ToArray());

      await Assert.That(cef1).Contains("CEF:0|V\\|1|P\\\\2|1 0|sec\\|ev\\\\1|sec\\|ev\\\\1|7|");
      await Assert.That(cef1).Contains("cat=a\\=b\\\\c\\nd\\re");

      using var stream2 = new MemoryStream();
      await AuditExporter.ExportCefAsync(
         ToAsync([nullMessageRecord]),
         stream2,
         messageFormatter: static _ => "Custom|Msg\nLine2");
      var cef2 = Encoding.UTF8.GetString(stream2.ToArray());

      await Assert.That(cef2).Contains("|Custom\\|Msg Line2|7|");
   }

   [Test]
   public async Task ExportersHandleEmptyStreamsMultiRecordBatchesAndCancellation()
   {
      using var emptyNdjson = new MemoryStream();
      await AuditExporter.ExportNdjsonAsync(ToAsync([]), emptyNdjson);
      await Assert.That(emptyNdjson.Length).IsEqualTo(0);

      using var emptyCsv = new MemoryStream();
      await AuditExporter.ExportCsvAsync(ToAsync([]), emptyCsv);
      var csvLines = Encoding.UTF8.GetString(emptyCsv.ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
      await Assert.That(csvLines.Length).IsEqualTo(1);

      using var emptyCef = new MemoryStream();
      await AuditExporter.ExportCefAsync(ToAsync([]), emptyCef);
      await Assert.That(emptyCef.Length).IsEqualTo(0);

      using var cts = new CancellationTokenSource();
      cts.Cancel();

      await Assert.That(async () => await AuditExporter.ExportNdjsonAsync(ToAsync([CreateRecord()], cts.Token), new MemoryStream(), cts.Token))
         .Throws<OperationCanceledException>();
      await Assert.That(async () => await AuditExporter.ExportCsvAsync(ToAsync([CreateRecord()], cts.Token), new MemoryStream(), ct: cts.Token))
         .Throws<OperationCanceledException>();
      await Assert.That(async () => await AuditExporter.ExportCefAsync(ToAsync([CreateRecord()], cts.Token), new MemoryStream(), ct: cts.Token))
         .Throws<OperationCanceledException>();
   }

   [Test]
   public async Task ExportAsyncDispatchesAllFormatsAndValidatesNullArguments()
   {
      var records = new[] { CreateRecord(0, message: "hello") };

      using var ndjsonStream = new MemoryStream();
      await AuditExporter.ExportAsync(ToAsync(records), ndjsonStream, new AuditExportOptions { Format = AuditExportFormat.Ndjson });
      await Assert.That(Encoding.UTF8.GetString(ndjsonStream.ToArray())).Contains("\"code\":\"exp.ev\"");

      using var csvStream = new MemoryStream();
      await AuditExporter.ExportAsync(ToAsync(records), csvStream, new AuditExportOptions { Format = AuditExportFormat.Csv });
      await Assert.That(Encoding.UTF8.GetString(csvStream.ToArray())).StartsWith("Id,OccurredAtUtc,");

      using var cefStream = new MemoryStream();
      await AuditExporter.ExportAsync(ToAsync(records), cefStream, new AuditExportOptions { Format = AuditExportFormat.Cef });
      await Assert.That(Encoding.UTF8.GetString(cefStream.ToArray())).StartsWith("CEF:0|");

      await Assert.That(async () => await AuditExporter.ExportNdjsonAsync(null!, new MemoryStream())).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditExporter.ExportNdjsonAsync(ToAsync([]), null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditExporter.ExportCsvAsync(null!, new MemoryStream())).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditExporter.ExportCsvAsync(ToAsync([]), null!)).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditExporter.ExportCefAsync(null!, new MemoryStream())).Throws<ArgumentNullException>();
      await Assert.That(async () => await AuditExporter.ExportCefAsync(ToAsync([]), null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task RecordJsonCodecRoundTripsMinimalRecordWithNullOptionalFields()
   {
      var minimal = new AuditRecord
      {
         Id = AuditRecordId.NewId(BaseTime),
         OccurredAtUtc = BaseTime,
         EventCode = "min.ev",
         EventVersion = 1,
         Category = "min",
         Severity = AuditSeverity.Trace
      };

      var line = AuditRecordJsonCodec.SerializeLine(minimal);

      await Assert.That(line[^1]).IsEqualTo((byte)'\n');
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine(line, out var parsed)).IsTrue();
      await Assert.That(parsed).IsNotNull();
      await Assert.That(parsed!.Id).IsEqualTo(minimal.Id);
      await Assert.That(parsed.EventCode).IsEqualTo("min.ev");
      await Assert.That(parsed.Severity).IsEqualTo(AuditSeverity.Trace);
      await Assert.That(parsed.ScopeType).IsNull();
      await Assert.That(parsed.ScopeId).IsNull();
      await Assert.That(parsed.ActorId).IsNull();
      await Assert.That(parsed.ExtraJson).IsNull();
      await Assert.That(parsed.OperationId).IsNull();
      await Assert.That(parsed.Hash.IsEmpty).IsTrue();
   }

   [Test]
   public async Task RecordJsonCodecRejectsMalformedTokensForEveryField()
   {
      string[] malformedInputs =
      [
         "",
         "[]",
         "{\"code\":\"ok\"",
         "{\"id\":\"not-a-guid\",\"code\":\"ok\"}",
         "{\"ts\":\"not-a-date\",\"code\":\"ok\"}",
         "{\"ver\":9999999999999,\"code\":\"ok\"}",
         "{\"cat\":123,\"code\":\"ok\"}",
         "{\"sev\":\"high\",\"code\":\"ok\"}",
         "{\"st\":1,\"code\":\"ok\"}",
         "{\"si\":1,\"code\":\"ok\"}",
         "{\"act\":1,\"code\":\"ok\"}",
         "{\"tgt\":1,\"code\":\"ok\"}",
         "{\"sub\":1,\"code\":\"ok\"}",
         "{\"msg\":1,\"code\":\"ok\"}",
         "{\"pl\":1,\"code\":\"ok\"}",
         "{\"ex\":1,\"code\":\"ok\"}",
         "{\"tr\":1,\"code\":\"ok\"}",
         "{\"cor\":1,\"code\":\"ok\"}",
         "{\"op\":\"bad-guid\",\"code\":\"ok\"}",
         "{\"op\":123,\"code\":\"ok\"}",
         "{\"ip\":1,\"code\":\"ok\"}",
         "{\"ua\":1,\"code\":\"ok\"}",
         "{\"seq\":-1,\"code\":\"ok\"}",
         "{\"seq\":\"bad\",\"code\":\"ok\"}",
         "{\"ph\":\"not-64-hex\",\"code\":\"ok\"}",
         "{\"ph\":123,\"code\":\"ok\"}",
         "{\"h\":\"not-64-hex\",\"code\":\"ok\"}",
         "{\"h\":123,\"code\":\"ok\"}",
         "{\"cat\":\"no-code\"}"
      ];

      foreach (var input in malformedInputs)
      {
         var ok = AuditRecordJsonCodec.TryDeserializeLine(Encoding.UTF8.GetBytes(input), out var parsed);
         await Assert.That(ok).IsFalse();
         await Assert.That(parsed).IsNull();
      }
   }

   [Test]
   public async Task RecordJsonCodecSkipsUnknownPropertiesNormalizesUnknownSeverityAndValidatesNulls()
   {
      var json = """{"code":"ev.ok","sev":250,"op":null,"pl":null,"unknownObj":{"nested":[1,2]},"unknownArr":[true,false]}"""u8;

      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine(json, out var parsed)).IsTrue();
      await Assert.That(parsed).IsNotNull();
      await Assert.That(parsed!.Severity).IsEqualTo(AuditSeverity.Info);
      await Assert.That(parsed.OperationId).IsNull();
      await Assert.That(parsed.PayloadJson).IsEqualTo("{}");

      var buffer = new ArrayBufferWriter<byte>();
      var sample = CreateRecord();

      await Assert.That(() => AuditRecordJsonCodec.WriteLine(null!, sample)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditRecordJsonCodec.WriteLine(buffer, null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditRecordJsonCodec.SerializeLine(null!)).Throws<ArgumentNullException>();
   }
}
