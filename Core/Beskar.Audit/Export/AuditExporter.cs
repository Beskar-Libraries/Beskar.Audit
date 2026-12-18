using System.Buffers;
using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Memory.Writers;

namespace Beskar.Audit.Export;

/// <summary>
/// Streaming compliance exporters for external auditors and SIEM platforms:
/// NDJSON, RFC 4180 CSV (with spreadsheet formula-injection neutralization), and ArcSight CEF:0.
/// </summary>
public static class AuditExporter
{
   private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

   private static readonly SearchValues<char> CsvQuoteChars = SearchValues.Create(",\"\n\r");
   private static readonly SearchValues<char> CefHeaderEscapeChars = SearchValues.Create("\\|\r\n");
   private static readonly SearchValues<char> CefExtensionEscapeChars = SearchValues.Create("\\=\r\n");

   private const int StackCharThreshold = 256;

   /// <summary>Exports <paramref name="records"/> to <paramref name="destination"/> according to <paramref name="options"/>.</summary>
   public static Task ExportAsync(
      IAsyncEnumerable<AuditRecord> records,
      Stream destination,
      AuditExportOptions? options = null,
      CancellationToken ct = default)
   {
      var resolved = options ?? new AuditExportOptions();

      return resolved.Format switch
      {
         AuditExportFormat.Csv => ExportCsvAsync(
            records,
            destination,
            resolved.NeutralizeCsvFormulaInjection,
            resolved.MessageFormatter,
            ct),
         AuditExportFormat.Cef => ExportCefAsync(
            records,
            destination,
            resolved.DeviceVendor,
            resolved.DeviceProduct,
            resolved.DeviceVersion,
            resolved.MessageFormatter,
            ct),
         _ => ExportNdjsonAsync(records, destination, ct)
      };
   }

   /// <summary>Streams newline-delimited UTF-8 JSON records to <paramref name="destination"/> using a reusable buffer.</summary>
   public static async Task ExportNdjsonAsync(
      IAsyncEnumerable<AuditRecord> records,
      Stream destination,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ArgumentNullException.ThrowIfNull(destination);

      var buffer = new ArrayBufferWriter<byte>(512);

      await foreach (var record in records.WithCancellation(ct).ConfigureAwait(false))
      {
         buffer.ResetWrittenCount();
         AuditRecordJsonCodec.WriteLine(buffer, record);
         await destination.WriteAsync(buffer.WrittenMemory, ct).ConfigureAwait(false);
      }

      await destination.FlushAsync(ct).ConfigureAwait(false);
   }

   /// <summary>Streams RFC 4180 CSV rows with optional spreadsheet formula-injection neutralization.</summary>
   public static async Task ExportCsvAsync(
      IAsyncEnumerable<AuditRecord> records,
      Stream destination,
      bool neutralizeFormulaInjection = true,
      Func<AuditRecord, string?>? messageFormatter = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ArgumentNullException.ThrowIfNull(destination);

      await using var writer = new StreamWriter(destination, Utf8NoBom, bufferSize: 16384, leaveOpen: true);

      await writer.WriteLineAsync(
         "Id,OccurredAtUtc,ScopeType,ScopeId,ScopeSequence,EventCode,EventVersion,Category,Severity,ActorId,TargetId,Message,PayloadJson,ExtraJson,TraceId,ClientIp,Hash")
         .ConfigureAwait(false);

      await foreach (var record in records.WithCancellation(ct).ConfigureAwait(false))
      {
         var displayMessage = messageFormatter is not null
            ? messageFormatter(record) ?? record.Message
            : record.Message;

         await writer.WriteAsync(record.Id.Value.ToString("D", CultureInfo.InvariantCulture)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(record.OccurredAtUtc.ToString("O", CultureInfo.InvariantCulture)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.ScopeType, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.ScopeId, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(record.ScopeSequence.Value.ToString(CultureInfo.InvariantCulture)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.EventCode, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(record.EventVersion.ToString(CultureInfo.InvariantCulture)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.Category, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(record.Severity.ToFastString()).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.ActorId, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.TargetId, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(displayMessage, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.PayloadJson, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.ExtraJson, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.TraceId, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteAsync(FormatCsvCell(record.ClientIp, neutralizeFormulaInjection)).ConfigureAwait(false);
         await writer.WriteAsync(',').ConfigureAwait(false);
         await writer.WriteLineAsync(record.Hash.ToString()).ConfigureAwait(false);
      }

      await writer.FlushAsync(ct).ConfigureAwait(false);
   }

   /// <summary>Streams ArcSight Common Event Format (<c>CEF:0</c>) lines compatible with Splunk, Sentinel, and QRadar.</summary>
   public static async Task ExportCefAsync(
      IAsyncEnumerable<AuditRecord> records,
      Stream destination,
      string deviceVendor = "Beskar",
      string deviceProduct = "Beskar.Audit",
      string deviceVersion = "11.0.0",
      Func<AuditRecord, string?>? messageFormatter = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ArgumentNullException.ThrowIfNull(destination);

      var escapedVendor = EscapeCefHeader(deviceVendor);
      var escapedProduct = EscapeCefHeader(deviceProduct);
      var escapedVersion = EscapeCefHeader(deviceVersion);

      await using var writer = new StreamWriter(destination, Utf8NoBom, bufferSize: 16384, leaveOpen: true);

      await foreach (var record in records.WithCancellation(ct).ConfigureAwait(false))
      {
         var cefSeverity = record.Severity switch
         {
            AuditSeverity.Trace => 1,
            AuditSeverity.Info => 3,
            AuditSeverity.Notice => 5,
            AuditSeverity.Warning => 7,
            AuditSeverity.Critical => 9,
            AuditSeverity.Security => 10,
            _ => 3
         };

         var displayMessage = (messageFormatter is not null ? messageFormatter(record) : null)
            ?? record.Message
            ?? record.EventCode;

         var line = string.Create(
            CultureInfo.InvariantCulture,
            $"CEF:0|{escapedVendor}|{escapedProduct}|{escapedVersion}|{EscapeCefHeader(record.EventCode)}|{EscapeCefHeader(displayMessage)}|{cefSeverity}|rt={record.OccurredAtUtc.ToUnixTimeMilliseconds()} externalId={record.Id.Value:D} cat={EscapeCefExtension(record.Category)} suser={EscapeCefExtension(record.ActorId)} duser={EscapeCefExtension(record.TargetId)} src={EscapeCefExtension(record.ClientIp)} cs1Label=Scope cs1={EscapeCefExtension(record.ScopeKey.ToString())} cs2Label=Payload cs2={EscapeCefExtension(record.PayloadJson)}");

         await writer.WriteLineAsync(line).ConfigureAwait(false);
      }

      await writer.FlushAsync(ct).ConfigureAwait(false);
   }

   private static string FormatCsvCell(string? value, bool neutralizeFormula)
   {
      if (string.IsNullOrEmpty(value))
      {
         return string.Empty;
      }

      var span = value.AsSpan();
      var needsFormulaPrefix = neutralizeFormula && RequiresCsvFormulaNeutralization(span);
      var needsQuotes = needsFormulaPrefix
         || span.IndexOfAny(CsvQuoteChars) >= 0;

      if (!needsQuotes)
      {
         return value;
      }

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Add('"');

         if (needsFormulaPrefix)
         {
            writer.Add('\'');
         }

         for (var i = 0; i < span.Length; i++)
         {
            var ch = span[i];
            writer.Add(ch);

            if (ch == '"')
            {
               writer.Add('"');
            }
         }

         writer.Add('"');
         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static bool RequiresCsvFormulaNeutralization(ReadOnlySpan<char> span)
   {
      if (span[0] is '=' or '+' or '-' or '@' or '|' or '\t' or '\r' or '\n')
      {
         return true;
      }

      var trimmed = span.TrimStart();
      return !trimmed.IsEmpty && trimmed[0] is '=' or '+' or '-' or '@' or '|';
   }

   private static string EscapeCefHeader(string? value)
   {
      if (string.IsNullOrEmpty(value))
      {
         return string.Empty;
      }

      var span = value.AsSpan();

      if (span.IndexOfAny(CefHeaderEscapeChars) < 0)
      {
         return value;
      }

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         for (var i = 0; i < span.Length; i++)
         {
            var ch = span[i];

            switch (ch)
            {
               case '\\':
                  writer.Write(@"\\");
                  break;
               case '|':
                  writer.Write(@"\|");
                  break;
               case '\r':
               case '\n':
                  writer.Add(' ');
                  break;
               default:
                  writer.Add(ch);
                  break;
            }
         }

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static string EscapeCefExtension(string? value)
   {
      if (string.IsNullOrEmpty(value))
      {
         return string.Empty;
      }

      var span = value.AsSpan();

      if (span.IndexOfAny(CefExtensionEscapeChars) < 0)
      {
         return value;
      }

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         for (var i = 0; i < span.Length; i++)
         {
            var ch = span[i];

            switch (ch)
            {
               case '\\':
                  writer.Write(@"\\");
                  break;
               case '=':
                  writer.Write(@"\=");
                  break;
               case '\r':
                  writer.Write(@"\r");
                  break;
               case '\n':
                  writer.Write(@"\n");
                  break;
               default:
                  writer.Add(ch);
                  break;
            }
         }

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }
}
