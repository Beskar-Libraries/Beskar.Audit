using System.Buffers;
using System.Text.Json;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Benchmarks.Models;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Export;
using Beskar.Audit.Security;

namespace Beskar.Audit.Benchmarks.Core;

[MemoryDiagnoser]
public class EventSerializationBenchmarks
{
   private BenchmarkMemberBannedEvent _event;
   private DefaultAuditRedactor _redactor = null!;
   private ArrayBufferWriter<byte> _buffer = null!;
   private byte[] _payloadUtf8 = null!;
   private AuditRecord _record = null!;
   private byte[] _ndjsonLine = null!;

   [GlobalSetup]
   public void Setup()
   {
      _redactor = new DefaultAuditRedactor("benchmark-hmac-secret-key");
      _buffer = new ArrayBufferWriter<byte>(512);

      _event = new BenchmarkMemberBannedEvent(
         GuildId: "g-42",
         ActorId: "u-mod-1",
         MemberId: "u-raider-99",
         SubjectId: "sub-99",
         MemberEmail: "raider@example.com",
         InternalToken: "tok_live_secret_123456",
         IpHash: "203.0.113.55",
         Reason: "Automated raid spam",
         DurationDays: 30);

      using (var writer = new Utf8JsonWriter(_buffer))
      {
         writer.WriteStartObject();
         _event.WritePayloadJson(writer, _redactor, null);
         writer.WriteEndObject();
         writer.Flush();
      }

      _payloadUtf8 = _buffer.WrittenSpan.ToArray();

      _record = new AuditRecord
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero),
         EventCode = BenchmarkMemberBannedEvent.EventCode,
         EventVersion = BenchmarkMemberBannedEvent.EventVersion,
         Category = BenchmarkMemberBannedEvent.EventCategory,
         Severity = AuditSeverity.Warning,
         ScopeType = "guild",
         ScopeId = "g-42",
         ActorId = "u-mod-1",
         TargetId = "u-raider-99",
         SubjectId = "sub-99",
         Message = _event.FormatMessage(_redactor),
         PayloadUtf8 = _payloadUtf8,
         TraceId = "trace-bench-001",
         CorrelationId = "corr-bench-001"
      };

      _ndjsonLine = AuditRecordJsonCodec.SerializeLine(_record);
   }

   [GlobalCleanup]
   public void Cleanup()
      => _redactor.Dispose();

   [Benchmark]
   public int WritePayloadJsonGenerated()
   {
      _buffer.ResetWrittenCount();

      using var writer = new Utf8JsonWriter(_buffer);
      writer.WriteStartObject();
      _event.WritePayloadJson(writer, _redactor, null);
      writer.WriteEndObject();
      writer.Flush();

      return _buffer.WrittenCount;
   }

   [Benchmark]
   public bool TryReadPayloadJsonGenerated()
      => BenchmarkMemberBannedEvent.TryReadPayloadJson(_payloadUtf8, out _, null);

   [Benchmark]
   public string? FormatMessageDefault()
      => _event.FormatMessage(_redactor);

   [Benchmark]
   public string? FormatMessageLocalizedDe()
      => _event.FormatMessage("de", _redactor);

   [Benchmark]
   public int AuditRecordJsonCodecWriteLine()
   {
      _buffer.ResetWrittenCount();
      AuditRecordJsonCodec.WriteLine(_buffer, _record);

      return _buffer.WrittenCount;
   }

   [Benchmark]
   public bool AuditRecordJsonCodecTryDeserializeLine()
      => AuditRecordJsonCodec.TryDeserializeLine(_ndjsonLine, out _);
}
