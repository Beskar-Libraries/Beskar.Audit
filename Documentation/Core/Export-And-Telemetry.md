# Export & Telemetry

## Compliance Exporters (`AuditExporter`)

Streams any `IAsyncEnumerable<AuditRecord>` directly to a `Stream` in three formats:

```csharp
await AuditExporter.ExportAsync(
   reader.QueryAsync(query),
   outputStream,
   new AuditExportOptions
   {
      Format = AuditExportFormat.Csv, // Ndjson | Csv | Cef
      NeutralizeCsvFormulaInjection = true,
      DeviceVendor = "Beskar",
      DeviceProduct = "Beskar.Audit",
      DeviceVersion = "11.0.0",
      MessageFormatter = r => AuditEventCatalog.FormatRecord(r, "de", redactor)
   });
```

- **NDJSON** (`ExportNdjsonAsync` / `AuditRecordJsonCodec`): reflection-free UTF-8 newline-delimited JSON round-tripping all 22 fields.
- **CSV** (`ExportCsvAsync`): RFC 4180 quoting; when `NeutralizeCsvFormulaInjection = true` (default), prefixes cells starting with (or with leading whitespace before) `=`, `+`, `-`, `@`, `|`, `\t`, `\r`, or `\n` with `'` to prevent spreadsheet formula execution.
- **CEF:0** (`ExportCefAsync`): ArcSight Common Event Format compatible with Splunk, Microsoft Sentinel, and QRadar, escaping header (`\`, `|`, `\r`, `\n`) and extension (`\`, `=`, `\r`, `\n`) delimiters and mapping `AuditSeverity` (`Trace=1`, `Info=3`, `Notice=5`, `Warning=7`, `Critical=9`, `Security=10`).

## OpenTelemetry Metrics & Tracing

Both instruments use source/meter name `"Beskar.Audit"` (`AuditMetrics.MeterName` / `AuditActivitySource.Name`).

| Instrument | Type | Emitted By | Tags / Notes |
| --- | --- | --- | --- |
| `beskar.audit.recorded` | `Counter<long>` | Automatic (`AuditRecorder`) | `event.code`, `severity` |
| `beskar.audit.sink.errors` | `Counter<long>` | Automatic (`AuditRecorder`) | `sink` |
| `beskar.audit.alerts` | `Counter<long>` | Automatic (`AuditAnomalyEngine`) | `rule.id`, `severity` |
| `beskar.audit.write.duration_ms` | `Histogram<double>` | Automatic (`AuditRecorder`) | `event.code` |
| `beskar.audit.sink.dropped` | `Counter<long>` | Sink callback (`RecordDropped`) | Wire via `OnDropped` on buffered sinks |
| `beskar.audit.sink.retries` | `Counter<long>` | Sink callback (`RecordRetry`) | Wire via `OnRetry` on `ResilientAuditSink` |
| `beskar.audit.batch.size` | `Histogram<int>` | Sink callback (`RecordBatchFlushed`) | Wire via `OnBatchFlushed` on buffered sinks |
| `beskar.audit.buffer.depth` | `UpDownCounter<long>` | Manual (`AdjustBufferDepth`) | Buffered queue depth |

- `Beskar.Audit.Sinks` has no dependency on `Beskar.Audit`, so connect sink-level metrics via `OnBatchFlushed`, `OnDropped`, and `OnRetry` callbacks on `AuditMetrics`.

- Enable `Activity` spans on writes and operations via `options.EnableTracing = true`.
- Lock-free atomic totals (`TotalRecorded`, `TotalSinkErrors`, `TotalDropped`, `TotalRetried`, `TotalAlerts`) are always available on `AuditMetrics` without a `MeterListener`.

See [Beskar.Audit.Example.SecurityOps](../../Examples/Beskar.Audit.Example.SecurityOps/Program.cs) and [Beskar.Audit.Example.TamperForensics](../../Examples/Beskar.Audit.Example.TamperForensics/Program.cs).
