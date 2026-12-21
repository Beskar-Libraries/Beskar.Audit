using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Pools;

namespace Beskar.Audit.Mqtt.Serialization;

/// <summary>
/// Zero-reflection, NativeAOT-safe UTF-8 JSON and NDJSON wire codec for sending and receiving
/// <see cref="AuditRecord"/> payloads over MQTT.
/// </summary>
public static class AuditMqttWireCodec
{
   internal const int MaxPayloadBytes = 4 * 1024 * 1024;
   internal const int MaxBatchRecords = 10_000;

   private static readonly DisposableObjectPool<AuditMqttJsonBufferState> WriterPool = new(
      new ObjectPoolOptions<AuditMqttJsonBufferState>
      {
         FactoryFunc = static () => new AuditMqttJsonBufferState(),
         ReturnFunc = static state => state.TryReset(),
         MaxSize = 128
      });

   /// <summary>Writes a compact UTF-8 JSON representation of <paramref name="record"/> into <paramref name="destination"/>.</summary>
   public static void WriteRecord(IBufferWriter<byte> destination, AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(destination);
      ArgumentNullException.ThrowIfNull(record);

      using var rental = WriterPool.Rent();
      var state = rental.Value;

      state.Writer.Reset(destination);
      WriteObject(state.Writer, record);
      state.Writer.Flush();
   }

   /// <summary>Serializes a single <see cref="AuditRecord"/> into UTF-8 JSON bytes.</summary>
   public static byte[] SerializeRecord(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      using var rental = WriterPool.Rent();
      var state = rental.Value;

      WriteObject(state.Writer, record);
      state.Writer.Flush();

      return state.Buffer.WrittenSpan.ToArray();
   }

   /// <summary>Writes <paramref name="records"/> as newline-delimited UTF-8 JSON (NDJSON) into <paramref name="destination"/>.</summary>
   public static void WriteBatch(IBufferWriter<byte> destination, IReadOnlyList<AuditRecord> records)
   {
      ArgumentNullException.ThrowIfNull(destination);
      ArgumentNullException.ThrowIfNull(records);

      if (records.Count == 0)
      {
         return;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      using var rental = WriterPool.Rent();
      var state = rental.Value;

      for (var i = 0; i < records.Count; i++)
      {
         state.Writer.Reset(destination);
         WriteObject(state.Writer, records[i]);
         state.Writer.Flush();

         var newline = destination.GetSpan(1);
         newline[0] = (byte)'\n';
         destination.Advance(1);
      }
   }

   /// <summary>Serializes a batch of <see cref="AuditRecord"/> instances into UTF-8 NDJSON bytes.</summary>
   public static byte[] SerializeBatch(IReadOnlyList<AuditRecord> records)
   {
      ArgumentNullException.ThrowIfNull(records);

      if (records.Count == 0)
      {
         return [];
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      using var rental = WriterPool.Rent();
      var state = rental.Value;
      var buffer = state.Buffer;

      for (var i = 0; i < records.Count; i++)
      {
         if (i > 0)
         {
            state.Writer.Reset(buffer);
         }

         WriteObject(state.Writer, records[i]);
         state.Writer.Flush();

         var newline = buffer.GetSpan(1);
         newline[0] = (byte)'\n';
         buffer.Advance(1);
      }

      return buffer.WrittenSpan.ToArray();
   }

   /// <summary>Deserializes a single UTF-8 JSON object into an <see cref="AuditRecord"/> without reflection.</summary>
   public static bool TryDeserializeRecord(ReadOnlySpan<byte> utf8Json, out AuditRecord? record)
   {
      record = null;

      if (utf8Json.Length > MaxPayloadBytes)
      {
         return false;
      }

      var trimmed = TrimJsonWhitespace(utf8Json);

      if (trimmed.IsEmpty)
      {
         return false;
      }

      try
      {
         var reader = new Utf8JsonReader(trimmed);

         if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
         {
            return false;
         }

         var id = AuditRecordId.Empty;
         var occurredAtUtc = default(DateTimeOffset);
         var eventCode = string.Empty;
         var eventVersion = 1;
         var category = string.Empty;
         var severity = AuditSeverity.Info;
         string? scopeType = null;
         string? scopeId = null;
         string? actorId = null;
         string? targetId = null;
         string? subjectId = null;
         string? message = null;
         var payloadJson = "{}";
         string? extraJson = null;
         string? traceId = null;
         string? correlationId = null;
         AuditOperationId? operationId = null;
         string? clientIp = null;
         string? userAgent = null;
         var scopeSequence = AuditSequenceNumber.Genesis;
         var previousHash = AuditHash.Empty;
         var hash = AuditHash.Empty;
         var closed = false;

         while (reader.Read())
         {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
               closed = true;
               break;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
               return false;
            }

            if (reader.ValueTextEquals("id"u8))
            {
               if (!reader.Read() || reader.TokenType != JsonTokenType.String || !reader.TryGetGuid(out var parsedId))
               {
                  return false;
               }

               id = new AuditRecordId(parsedId);
            }
            else if (reader.ValueTextEquals("ts"u8))
            {
               if (!reader.Read() || reader.TokenType != JsonTokenType.String || !reader.TryGetDateTimeOffset(out occurredAtUtc))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("code"u8))
            {
               if (!reader.Read() || reader.TokenType != JsonTokenType.String)
               {
                  return false;
               }

               eventCode = reader.GetString() ?? string.Empty;
            }
            else if (reader.ValueTextEquals("ver"u8))
            {
               if (!reader.Read() || reader.TokenType != JsonTokenType.Number || !reader.TryGetInt32(out eventVersion) || eventVersion < 1)
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("cat"u8))
            {
               if (!reader.Read() || reader.TokenType != JsonTokenType.String)
               {
                  return false;
               }

               category = reader.GetString() ?? string.Empty;
            }
            else if (reader.ValueTextEquals("sev"u8))
            {
               if (!reader.Read() || reader.TokenType != JsonTokenType.Number || !reader.TryGetByte(out var rawSeverityByte))
               {
                  return false;
               }

               var rawSeverity = (AuditSeverity)rawSeverityByte;
               severity = rawSeverity.IsFastDefined() ? rawSeverity : AuditSeverity.Info;
            }
            else if (reader.ValueTextEquals("st"u8))
            {
               if (!TryReadNullableString(ref reader, out scopeType))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("si"u8))
            {
               if (!TryReadNullableString(ref reader, out scopeId))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("act"u8))
            {
               if (!TryReadNullableString(ref reader, out actorId))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("tgt"u8))
            {
               if (!TryReadNullableString(ref reader, out targetId))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("sub"u8))
            {
               if (!TryReadNullableString(ref reader, out subjectId))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("msg"u8))
            {
               if (!TryReadNullableString(ref reader, out message))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("pl"u8))
            {
               if (!TryReadNullableString(ref reader, out var parsedPayload))
               {
                  return false;
               }

               payloadJson = string.IsNullOrWhiteSpace(parsedPayload) ? "{}" : parsedPayload;
            }
            else if (reader.ValueTextEquals("ex"u8))
            {
               if (!TryReadNullableString(ref reader, out extraJson))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("tr"u8))
            {
               if (!TryReadNullableString(ref reader, out traceId))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("cor"u8))
            {
               if (!TryReadNullableString(ref reader, out correlationId))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("op"u8))
            {
               if (!reader.Read())
               {
                  return false;
               }

               if (reader.TokenType == JsonTokenType.Null)
               {
                  operationId = null;
               }
               else if (reader.TokenType == JsonTokenType.String && reader.TryGetGuid(out var opGuid))
               {
                  operationId = new AuditOperationId(opGuid);
               }
               else
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("ip"u8))
            {
               if (!TryReadNullableString(ref reader, out clientIp))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("ua"u8))
            {
               if (!TryReadNullableString(ref reader, out userAgent))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("seq"u8))
            {
               if (!reader.Read() || reader.TokenType != JsonTokenType.Number || !reader.TryGetInt64(out var seqValue) || seqValue < 0)
               {
                  return false;
               }

               scopeSequence = new AuditSequenceNumber(seqValue);
            }
            else if (reader.ValueTextEquals("ph"u8))
            {
               if (!TryReadHash(ref reader, out previousHash))
               {
                  return false;
               }
            }
            else if (reader.ValueTextEquals("h"u8))
            {
               if (!TryReadHash(ref reader, out hash))
               {
                  return false;
               }
            }
            else
            {
               if (!reader.Read())
               {
                  return false;
               }

               if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
               {
                  reader.Skip();
               }
            }
         }

         if (!closed || reader.Read() || string.IsNullOrWhiteSpace(eventCode))
         {
            return false;
         }

         record = new AuditRecord
         {
            Id = id,
            OccurredAtUtc = occurredAtUtc,
            EventCode = eventCode,
            EventVersion = eventVersion,
            Category = category,
            Severity = severity,
            ScopeType = scopeType,
            ScopeId = scopeId,
            ActorId = actorId,
            TargetId = targetId,
            SubjectId = subjectId,
            Message = message,
            PayloadJson = payloadJson,
            ExtraJson = extraJson,
            TraceId = traceId,
            CorrelationId = correlationId,
            OperationId = operationId,
            ClientIp = clientIp,
            UserAgent = userAgent,
            ScopeSequence = scopeSequence,
            PreviousHash = previousHash,
            Hash = hash
         };

         return true;
      }
      catch (JsonException)
      {
         return false;
      }
      catch (FormatException)
      {
         return false;
      }
      catch (InvalidOperationException)
      {
         return false;
      }
      catch (ArgumentOutOfRangeException)
      {
         return false;
      }
   }

   /// <summary>
   /// Decodes either a single JSON <see cref="AuditRecord"/> or a multi-line NDJSON batch into <paramref name="destination"/>.
   /// Returns <c>true</c> if at least one valid record was decoded and zero non-empty lines failed to parse.
   /// </summary>
   public static bool TryDeserializePayload(
      ReadOnlySpan<byte> payloadUtf8,
      List<AuditRecord> destination,
      out int failedLines)
   {
      ArgumentNullException.ThrowIfNull(destination);

      failedLines = 0;

      if (payloadUtf8.Length > MaxPayloadBytes)
      {
         failedLines = 1;
         return false;
      }

      var remaining = TrimJsonWhitespace(payloadUtf8);

      if (remaining.IsEmpty)
      {
         return false;
      }

      var initialCount = destination.Count;
      var decodedCount = 0;

      while (!remaining.IsEmpty)
      {
         var newlineIndex = remaining.IndexOf((byte)'\n');
         ReadOnlySpan<byte> line;

         if (newlineIndex >= 0)
         {
            line = remaining[..newlineIndex];
            remaining = remaining[(newlineIndex + 1)..];
         }
         else
         {
            line = remaining;
            remaining = [];
         }

         line = TrimJsonWhitespace(line);

         if (line.IsEmpty)
         {
            continue;
         }

         if (decodedCount >= MaxBatchRecords)
         {
            failedLines++;
            return false;
         }

         if (TryDeserializeRecord(line, out var record) && record is not null)
         {
            destination.Add(record);
            decodedCount++;
         }
         else
         {
            failedLines++;
         }
      }

      if (decodedCount == 0 && failedLines > 0 && TryDeserializeRecord(payloadUtf8, out var prettyRecord) && prettyRecord is not null)
      {
         if (destination.Count > initialCount)
         {
            destination.RemoveRange(initialCount, destination.Count - initialCount);
         }

         destination.Add(prettyRecord);
         failedLines = 0;
         return true;
      }

      return decodedCount > 0 && failedLines == 0;
   }

   private static bool TryReadNullableString(ref Utf8JsonReader reader, out string? value)
   {
      value = null;

      if (!reader.Read())
      {
         return false;
      }

      if (reader.TokenType == JsonTokenType.Null)
      {
         return true;
      }

      if (reader.TokenType != JsonTokenType.String)
      {
         return false;
      }

      value = reader.GetString();
      return true;
   }

   private static bool TryReadHash(ref Utf8JsonReader reader, out AuditHash value)
   {
      value = AuditHash.Empty;

      if (!reader.Read())
      {
         return false;
      }

      if (reader.TokenType == JsonTokenType.Null)
      {
         return true;
      }

      if (reader.TokenType != JsonTokenType.String)
      {
         return false;
      }

      var text = reader.GetString();

      if (string.IsNullOrEmpty(text))
      {
         return true;
      }

      return AuditHash.TryParse(text, CultureInfo.InvariantCulture, out value);
   }

   private static void WriteObject(Utf8JsonWriter writer, AuditRecord record)
   {
      writer.WriteStartObject();
      writer.WriteString("id"u8, record.Id.Value);
      writer.WriteString("ts"u8, record.OccurredAtUtc);
      writer.WriteString("code"u8, record.EventCode);
      writer.WriteNumber("ver"u8, record.EventVersion);
      writer.WriteString("cat"u8, record.Category);
      writer.WriteNumber("sev"u8, (byte)record.Severity);

      if (record.ScopeType is not null) writer.WriteString("st"u8, record.ScopeType);
      if (record.ScopeId is not null) writer.WriteString("si"u8, record.ScopeId);
      if (record.ActorId is not null) writer.WriteString("act"u8, record.ActorId);
      if (record.TargetId is not null) writer.WriteString("tgt"u8, record.TargetId);
      if (record.SubjectId is not null) writer.WriteString("sub"u8, record.SubjectId);
      if (record.Message is not null) writer.WriteString("msg"u8, record.Message);

      writer.WriteString("pl"u8, record.PayloadUtf8.Span);

      if (!record.ExtraUtf8.IsEmpty) writer.WriteString("ex"u8, record.ExtraUtf8.Span);
      if (record.TraceId is not null) writer.WriteString("tr"u8, record.TraceId);
      if (record.CorrelationId is not null) writer.WriteString("cor"u8, record.CorrelationId);
      if (record.OperationId.HasValue) writer.WriteString("op"u8, record.OperationId.Value.Value);
      if (record.ClientIp is not null) writer.WriteString("ip"u8, record.ClientIp);
      if (record.UserAgent is not null) writer.WriteString("ua"u8, record.UserAgent);
      if (!record.ScopeSequence.IsGenesis) writer.WriteNumber("seq"u8, record.ScopeSequence.Value);
      if (!record.PreviousHash.IsEmpty) writer.WriteString("ph"u8, record.PreviousHash.Value);
      if (!record.Hash.IsEmpty) writer.WriteString("h"u8, record.Hash.Value);

      writer.WriteEndObject();
   }

   private static ReadOnlySpan<byte> TrimJsonWhitespace(ReadOnlySpan<byte> span)
   {
      if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
      {
         span = span[3..];
      }

      while (!span.IsEmpty && span[0] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
      {
         span = span[1..];
      }

      while (!span.IsEmpty && span[^1] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
      {
         span = span[..^1];
      }

      return span;
   }
}
