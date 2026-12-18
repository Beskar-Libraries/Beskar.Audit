using System.Globalization;
using System.Text;
using BenchmarkDotNet.Attributes;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Topics;

namespace Beskar.Audit.Mqtt.Benchmarks;

[MemoryDiagnoser]
public class MqttCodecAndTopicBenchmarks
{
   private AuditMqttTopicConvention _convention = null!;
   private AuditRecord _singleRecord = null!;
   private AuditRecord[] _batch100 = null!;
   private byte[] _singlePayload = null!;
   private byte[] _batch100Payload = null!;
   private byte[] _hmacKey = null!;
   private byte[] _validSignatureUtf8 = null!;
   private List<AuditRecord> _decodeBuffer = null!;

   [GlobalSetup]
   public void Setup()
   {
      var fixedUtc = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
      _convention = AuditMqttTopicConvention.Default;
      _hmacKey = Encoding.UTF8.GetBytes("beskar-mqtt-benchmark-hmac-secret-2026");

      _singleRecord = new AuditRecord
      {
         Id = AuditRecordId.NewId(fixedUtc),
         OccurredAtUtc = fixedUtc,
         EventCode = "device.alert.raised",
         EventVersion = 1,
         Category = "security",
         Severity = AuditSeverity.Critical,
         ScopeType = "fleet",
         ScopeId = "alpha",
         ActorId = "watchdog",
         TargetId = "edge-01",
         Message = "Enclosure opened",
         PayloadJson = """{"sensor":"tamper","voltage":3.3}""",
         TraceId = "trace-mqtt-001",
         ScopeSequence = new AuditSequenceNumber(1),
         PreviousHash = AuditHash.Genesis,
         Hash = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture)
      };

      _batch100 = new AuditRecord[100];

      for (var i = 0; i < _batch100.Length; i++)
      {
         _batch100[i] = _singleRecord;
      }

      _singlePayload = AuditMqttWireCodec.SerializeRecord(_singleRecord);
      _batch100Payload = AuditMqttWireCodec.SerializeBatch(_batch100);
      _validSignatureUtf8 = Encoding.UTF8.GetBytes(AuditMqttSignature.ComputeSignature(_singlePayload, _hmacKey));
      _decodeBuffer = new List<AuditRecord>(100);
   }

   [Benchmark]
   public string FormatTopicString()
      => _convention.FormatTopic(_singleRecord);

   [Benchmark]
   public byte[] FormatTopicUtf8()
      => _convention.FormatTopicUtf8(_singleRecord);

   [Benchmark]
   public byte[] SerializeSingleRecord()
      => AuditMqttWireCodec.SerializeRecord(_singleRecord);

   [Benchmark]
   public bool DeserializeSingleRecord()
      => AuditMqttWireCodec.TryDeserializeRecord(_singlePayload, out _);

   [Benchmark]
   public byte[] SerializeBatch100Ndjson()
      => AuditMqttWireCodec.SerializeBatch(_batch100);

   [Benchmark]
   public int DeserializeBatch100Ndjson()
   {
      _decodeBuffer.Clear();
      AuditMqttWireCodec.TryDeserializePayload(_batch100Payload, _decodeBuffer, out _);

      return _decodeBuffer.Count;
   }

   [Benchmark]
   public int HmacSignatureWriteUtf8()
   {
      Span<byte> dest = stackalloc byte[71];
      AuditMqttSignature.WriteSignatureUtf8(_singlePayload, _hmacKey, dest);

      return dest[0];
   }

   [Benchmark]
   public bool HmacSignatureVerifyUtf8()
      => AuditMqttSignature.VerifySignature(_singlePayload, _validSignatureUtf8, _hmacKey);
}
