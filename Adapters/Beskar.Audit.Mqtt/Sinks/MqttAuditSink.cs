using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Mqtt.Common.Builders.Publishing;
using Beskar.Mqtt.Common.Interfaces;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Sinks;

/// <summary>
/// High-throughput <see cref="IAuditSink"/> publishing <see cref="AuditRecord"/> entries over any
/// <see cref="IMqttClient"/> transport (TCP, WebSockets, QUIC, Memory, NamedPipes, UDS) with hierarchical
/// topic routing, optional NDJSON batching, MQTT 5.0 metadata headers, and topic-bound HMAC-SHA256 signing.
/// </summary>
public sealed class MqttAuditSink : IAuditSink, IDisposable
{
   private const int SignatureUtf8Length = 7 + 64;

   private readonly IMqttClient _client;
   private readonly MqttAuditSinkOptions _options;
   private readonly byte[]? _hmacKey;
   private readonly byte[] _signatureHeaderUtf8;
   private readonly Lock _keyLock = new();

   private long _totalMessagesPublished;
   private long _totalRecordsPublished;
   private long _totalPublishErrors;
   private int _disposed;

   /// <summary>Total number of MQTT PUBLISH messages successfully sent.</summary>
   public long TotalMessagesPublished => Volatile.Read(ref _totalMessagesPublished);

   /// <summary>Total number of audit records successfully published across single and batched messages.</summary>
   public long TotalRecordsPublished => Volatile.Read(ref _totalRecordsPublished);

   /// <summary>Total number of failed publish attempts.</summary>
   public long TotalPublishErrors => Volatile.Read(ref _totalPublishErrors);

   /// <summary>Creates an MQTT audit sink backed by <paramref name="client"/>.</summary>
   public MqttAuditSink(IMqttClient client, MqttAuditSinkOptions? options = null)
   {
      _client = client ?? throw new ArgumentNullException(nameof(client));
      _options = options ?? new MqttAuditSinkOptions();

      if (_options.TopicConvention is null)
      {
         throw new ArgumentException("TopicConvention must not be null.", nameof(options));
      }

      var headerName = string.IsNullOrWhiteSpace(_options.SignatureHeaderName)
         ? AuditMqttHeaderNames.DefaultSignatureHeader
         : _options.SignatureHeaderName;

      _signatureHeaderUtf8 = Encoding.UTF8.GetBytes(headerName);

      if (!string.IsNullOrEmpty(_options.HmacSecret))
      {
         _hmacKey = Encoding.UTF8.GetBytes(_options.HmacSecret);
      }
   }

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      var topicBytes = ResolveTopicUtf8(record);
      var payloadBytes = AuditMqttWireCodec.SerializeRecord(record);
      var publishOptions = BuildSinglePublishOptions(record, topicBytes, payloadBytes);

      await PublishCoreAsync(publishOptions, recordCount: 1, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (records.Count == 0)
      {
         return;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      if (_options.BatchMode == AuditMqttBatchMode.PerRecord)
      {
         for (var i = 0; i < records.Count; i++)
         {
            await WriteAsync(records[i], ct).ConfigureAwait(false);
         }

         return;
      }

      if (records.Count <= AuditMqttWireCodec.MaxBatchRecords)
      {
         var singlePayload = AuditMqttWireCodec.SerializeBatch(records);

         if (singlePayload.Length <= AuditMqttWireCodec.MaxPayloadBytes)
         {
            var singlePublishOptions = BuildBatchPublishOptions(records.Count, singlePayload);
            await PublishCoreAsync(singlePublishOptions, records.Count, ct).ConfigureAwait(false);
            return;
         }
      }

      await PublishChunkedBatchAsync(records, ct).ConfigureAwait(false);
   }

   private async ValueTask PublishChunkedBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct)
   {
      var chunkBuffer = new ArrayBufferWriter<byte>(Math.Min(65536, AuditMqttWireCodec.MaxPayloadBytes));
      var recordBuffer = new ArrayBufferWriter<byte>(1024);
      var chunkCount = 0;

      for (var i = 0; i < records.Count; i++)
      {
         recordBuffer.ResetWrittenCount();
         AuditMqttWireCodec.WriteRecord(recordBuffer, records[i]);

         var lineLength = recordBuffer.WrittenCount + 1;

         if (chunkCount > 0
            && (chunkCount >= AuditMqttWireCodec.MaxBatchRecords
               || chunkBuffer.WrittenCount + lineLength > AuditMqttWireCodec.MaxPayloadBytes))
         {
            var chunkPayload = chunkBuffer.WrittenSpan.ToArray();
            var chunkOptions = BuildBatchPublishOptions(chunkCount, chunkPayload);
            await PublishCoreAsync(chunkOptions, chunkCount, ct).ConfigureAwait(false);

            chunkBuffer.ResetWrittenCount();
            chunkCount = 0;
         }

         var span = chunkBuffer.GetSpan(lineLength);
         recordBuffer.WrittenSpan.CopyTo(span);
         span[recordBuffer.WrittenCount] = (byte)'\n';
         chunkBuffer.Advance(lineLength);
         chunkCount++;
      }

      if (chunkCount > 0)
      {
         var chunkPayload = chunkBuffer.WrittenSpan.ToArray();
         var chunkOptions = BuildBatchPublishOptions(chunkCount, chunkPayload);
         await PublishCoreAsync(chunkOptions, chunkCount, ct).ConfigureAwait(false);
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      using (_keyLock.EnterScope())
      {
         if (Interlocked.Exchange(ref _disposed, 1) != 0)
         {
            return;
         }

         if (_hmacKey is not null)
         {
            CryptographicOperations.ZeroMemory(_hmacKey);
         }
      }
   }

   private ReadOnlyMemory<byte> ResolveTopicUtf8(AuditRecord record)
   {
      if (_options.TopicSelector is not null)
      {
         var customTopic = _options.TopicSelector(record);

         if (string.IsNullOrWhiteSpace(customTopic))
         {
            throw new InvalidOperationException("TopicSelector returned an empty MQTT topic.");
         }

         return Encoding.UTF8.GetBytes(customTopic);
      }

      return _options.TopicConvention.FormatTopicUtf8(record);
   }

   private PublishOptions BuildSinglePublishOptions(
      AuditRecord record,
      ReadOnlyMemory<byte> topicUtf8,
      byte[] payloadBytes)
   {
      var propertyCapacity = _options.IncludeMetadataUserProperties || _hmacKey is not null ? 256 : -1;
      var options = new PublishOptions(propertyCapacity)
      {
         TopicUtf8Bytes = topicUtf8,
         Payload = new ReadOnlySequence<byte>(payloadBytes),
         QualityOfService = _options.QualityOfService,
         Retain = _options.Retain,
         PayloadFormat = PayloadFormat.CharacterData,
         ContentTypeUtf8Bytes = AuditMqttHeaderNames.JsonContentTypeUtf8,
         MessageExpiryInterval = _options.MessageExpiryIntervalSeconds
      };

      if (_options.IncludeMetadataUserProperties)
      {
         Span<byte> guidUtf8 = stackalloc byte[36];

         if (Utf8Formatter.TryFormat(record.Id.Value, guidUtf8, out var guidWritten, 'D'))
         {
            options.UserProperties.Add(AuditMqttHeaderNames.AuditId, guidUtf8[..guidWritten]);
         }

         options.UserProperties.Add("audit.code".AsSpan(), record.EventCode.AsSpan());
         options.UserProperties.Add("audit.severity".AsSpan(), record.Severity.ToFastString().AsSpan());

         if (!string.IsNullOrEmpty(record.Category))
         {
            options.UserProperties.Add("audit.category".AsSpan(), record.Category.AsSpan());
         }

         var scope = record.ScopeKey;

         if (!scope.IsGlobal)
         {
            options.UserProperties.Add("audit.scope".AsSpan(), scope.ToString().AsSpan());
         }

         if (!string.IsNullOrEmpty(record.TraceId))
         {
            options.UserProperties.Add("audit.trace_id".AsSpan(), record.TraceId.AsSpan());
         }
      }

      AppendSignatureIfConfigured(options, topicUtf8.Span, payloadBytes);

      return options;
   }

   private PublishOptions BuildBatchPublishOptions(int recordCount, byte[] payloadBytes)
   {
      var propertyCapacity = _options.IncludeMetadataUserProperties || _hmacKey is not null ? 256 : -1;
      var batchTopicUtf8 = _options.TopicConvention.BatchTopicUtf8;
      var options = new PublishOptions(propertyCapacity)
      {
         TopicUtf8Bytes = batchTopicUtf8,
         Payload = new ReadOnlySequence<byte>(payloadBytes),
         QualityOfService = _options.QualityOfService,
         Retain = _options.Retain,
         PayloadFormat = PayloadFormat.CharacterData,
         ContentTypeUtf8Bytes = AuditMqttHeaderNames.NdjsonContentTypeUtf8,
         MessageExpiryInterval = _options.MessageExpiryIntervalSeconds
      };

      if (_options.IncludeMetadataUserProperties)
      {
         Span<byte> countUtf8 = stackalloc byte[16];

         if (Utf8Formatter.TryFormat(recordCount, countUtf8, out var countWritten))
         {
            options.UserProperties.Add(AuditMqttHeaderNames.BatchCount, countUtf8[..countWritten]);
         }
      }

      AppendSignatureIfConfigured(options, batchTopicUtf8.Span, payloadBytes);

      return options;
   }

   private void AppendSignatureIfConfigured(
      PublishOptions options,
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payloadBytes)
   {
      if (_hmacKey is null)
      {
         return;
      }

      Span<byte> signatureUtf8 = stackalloc byte[SignatureUtf8Length];

      try
      {
         using (_keyLock.EnterScope())
         {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            AuditMqttSignature.WriteSignatureUtf8(topicUtf8, payloadBytes, _hmacKey, signatureUtf8);
         }

         options.UserProperties.Add(_signatureHeaderUtf8, signatureUtf8);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(signatureUtf8);
      }
   }

   private async ValueTask PublishCoreAsync(
      PublishOptions publishOptions,
      int recordCount,
      CancellationToken ct)
   {
      try
      {
         var result = await _client.PublishAsync(publishOptions, ct).ConfigureAwait(false);

         if (result.Failed)
         {
            var topicLabel = Encoding.UTF8.GetString(publishOptions.TopicUtf8Bytes.Span);
            throw new InvalidOperationException(
               string.Create(CultureInfo.InvariantCulture, $"MQTT audit publish failed on topic '{topicLabel}': {result.Error.Detail}"));
         }

         if (result.Success.ReasonCode >= PubAckReasonCode.UnspecifiedError)
         {
            var topicLabel = Encoding.UTF8.GetString(publishOptions.TopicUtf8Bytes.Span);
            throw new InvalidOperationException(
               string.Create(CultureInfo.InvariantCulture, $"MQTT broker rejected audit publish on topic '{topicLabel}' with reason code {result.Success.ReasonCode}."));
         }

         Interlocked.Increment(ref _totalMessagesPublished);
         Interlocked.Add(ref _totalRecordsPublished, recordCount);
      }
      catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
      {
         Interlocked.Increment(ref _totalPublishErrors);

         if (_options.OnPublishError is not null)
         {
            var topicLabel = Encoding.UTF8.GetString(publishOptions.TopicUtf8Bytes.Span);
            _options.OnPublishError(topicLabel, ex);
         }

         if (_options.ThrowOnPublishFailure)
         {
            throw;
         }
      }
   }
}
