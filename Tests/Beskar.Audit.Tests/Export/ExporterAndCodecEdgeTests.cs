using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Export;

namespace Beskar.Audit.Tests.Export;

public sealed class ExporterAndCodecEdgeTests
{
   [Test]
   public async Task CsvExportNeutralizesLeadingWhitespaceAndNewlineFormulaInjection()
   {
      var now = new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);

      AuditRecord[] records =
      [
         new()
         {
            Id = AuditRecordId.NewId(now),
            OccurredAtUtc = now,
            EventCode = "csv.leading.space",
            EventVersion = 1,
            Category = "security",
            Severity = AuditSeverity.Warning,
            Message = " =CMD|' /C calc'!A0"
         },
         new()
         {
            Id = AuditRecordId.NewId(now.AddSeconds(1)),
            OccurredAtUtc = now.AddSeconds(1),
            EventCode = "csv.leading.newline",
            EventVersion = 1,
            Category = "security",
            Severity = AuditSeverity.Warning,
            Message = "\n=HYPERLINK(\"http://evil.test\")"
         }
      ];

      using var stream = new MemoryStream();
      await AuditExporter.ExportCsvAsync(ToAsync(records), stream, neutralizeFormulaInjection: true);

      var csv = Encoding.UTF8.GetString(stream.ToArray());

      await Assert.That(csv).Contains("\"' =CMD|' /C calc'!A0\"");
      await Assert.That(csv).Contains("\"'\n=HYPERLINK(\"\"http://evil.test\"\")\"");
   }

   [Test]
   public async Task RecordJsonCodecReturnsFalseOnWrongPropertyTokenTypesAndTrailingGarbage()
   {
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine("{\"code\":123}"u8, out _)).IsFalse();
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine("{\"ver\":\"bad\",\"code\":\"x\"}"u8, out _)).IsFalse();
      await Assert.That(AuditRecordJsonCodec.TryDeserializeLine("{\"code\":\"a\"}{\"code\":\"b\"}"u8, out _)).IsFalse();
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsync(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
      }

      await Task.CompletedTask;
   }
}
