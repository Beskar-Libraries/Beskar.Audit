using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Owners;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal static class EfCoreOutboxJsonCodec
{
   private const int InitialJsonBufferCapacity = 512;
   private const int StackByteThreshold = 1024;

   public static string SerializeToJson(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      var buffer = new ArrayBufferWriter<byte>(InitialJsonBufferCapacity);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();

         writer.WriteString("id"u8, record.Id.Value);
         writer.WriteString("ts"u8, record.OccurredAtUtc);
         writer.WriteString("code"u8, record.EventCode);
         writer.WriteNumber("ver"u8, record.EventVersion);
         writer.WriteString("cat"u8, record.Category);
         writer.WriteNumber("sev"u8, (byte)record.Severity);

         if (record.ScopeType is not null)
         {
            writer.WriteString("st"u8, record.ScopeType);
         }

         if (record.ScopeId is not null)
         {
            writer.WriteString("si"u8, record.ScopeId);
         }

         if (record.ActorId is not null)
         {
            writer.WriteString("act"u8, record.ActorId);
         }

         if (record.TargetId is not null)
         {
            writer.WriteString("tgt"u8, record.TargetId);
         }

         if (record.SubjectId is not null)
         {
            writer.WriteString("sub"u8, record.SubjectId);
         }

         if (record.Message is not null)
         {
            writer.WriteString("msg"u8, record.Message);
         }

         writer.WriteString("pl"u8, record.PayloadUtf8.Span);

         if (!record.ExtraUtf8.IsEmpty)
         {
            writer.WriteString("ex"u8, record.ExtraUtf8.Span);
         }

         if (record.TraceId is not null)
         {
            writer.WriteString("tr"u8, record.TraceId);
         }

         if (record.CorrelationId is not null)
         {
            writer.WriteString("cor"u8, record.CorrelationId);
         }

         if (record.OperationId.HasValue)
         {
            writer.WriteString("op"u8, record.OperationId.Value.Value);
         }

         if (record.ClientIp is not null)
         {
            writer.WriteString("ip"u8, record.ClientIp);
         }

         if (record.UserAgent is not null)
         {
            writer.WriteString("ua"u8, record.UserAgent);
         }

         if (!record.ScopeSequence.IsGenesis)
         {
            writer.WriteNumber("seq"u8, record.ScopeSequence.Value);
         }

         if (!record.PreviousHash.IsEmpty)
         {
            writer.WriteString("ph"u8, record.PreviousHash.Value);
         }

         if (!record.Hash.IsEmpty)
         {
            writer.WriteString("h"u8, record.Hash.Value);
         }

         writer.WriteEndObject();
         writer.Flush();
      }

      return Encoding.UTF8.GetString(buffer.WrittenSpan);
   }

   public static bool TryDeserialize(ReadOnlySpan<char> json, out AuditRecord? record)
   {
      record = null;

      if (json.IsEmpty)
      {
         return false;
      }

      var byteCount = Encoding.UTF8.GetByteCount(json);
      Span<byte> stackBuffer = stackalloc byte[StackByteThreshold];

      using var owner = byteCount <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..byteCount])
         : new SpanOwner<byte>(byteCount, clearArray: false);

      var written = Encoding.UTF8.GetBytes(json, owner.Span);

      return TryDeserializeUtf8(owner.Span[..written], out record);
   }

   private static bool TryDeserializeUtf8(ReadOnlySpan<byte> utf8Json, out AuditRecord? record)
   {
      record = null;

      try
      {
         var reader = new Utf8JsonReader(utf8Json);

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
               continue;
            }

            if (reader.ValueTextEquals("id"u8))
            {
               if (!reader.Read()) break;
               id = new AuditRecordId(reader.GetGuid());
            }
            else if (reader.ValueTextEquals("ts"u8))
            {
               if (!reader.Read()) break;
               occurredAtUtc = reader.GetDateTimeOffset();
            }
            else if (reader.ValueTextEquals("code"u8))
            {
               if (!reader.Read()) break;
               eventCode = reader.GetString() ?? string.Empty;
            }
            else if (reader.ValueTextEquals("ver"u8))
            {
               if (!reader.Read()) break;
               eventVersion = reader.GetInt32();
            }
            else if (reader.ValueTextEquals("cat"u8))
            {
               if (!reader.Read()) break;
               category = reader.GetString() ?? string.Empty;
            }
            else if (reader.ValueTextEquals("sev"u8))
            {
               if (!reader.Read()) break;
               var rawSeverity = (AuditSeverity)reader.GetByte();
               severity = rawSeverity.IsFastDefined() ? rawSeverity : AuditSeverity.Info;
            }
            else if (reader.ValueTextEquals("st"u8))
            {
               if (!reader.Read()) break;
               scopeType = reader.GetString();
            }
            else if (reader.ValueTextEquals("si"u8))
            {
               if (!reader.Read()) break;
               scopeId = reader.GetString();
            }
            else if (reader.ValueTextEquals("act"u8))
            {
               if (!reader.Read()) break;
               actorId = reader.GetString();
            }
            else if (reader.ValueTextEquals("tgt"u8))
            {
               if (!reader.Read()) break;
               targetId = reader.GetString();
            }
            else if (reader.ValueTextEquals("sub"u8))
            {
               if (!reader.Read()) break;
               subjectId = reader.GetString();
            }
            else if (reader.ValueTextEquals("msg"u8))
            {
               if (!reader.Read()) break;
               message = reader.GetString();
            }
            else if (reader.ValueTextEquals("pl"u8))
            {
               if (!reader.Read()) break;
               payloadJson = reader.GetString() ?? "{}";
            }
            else if (reader.ValueTextEquals("ex"u8))
            {
               if (!reader.Read()) break;
               extraJson = reader.GetString();
            }
            else if (reader.ValueTextEquals("tr"u8))
            {
               if (!reader.Read()) break;
               traceId = reader.GetString();
            }
            else if (reader.ValueTextEquals("cor"u8))
            {
               if (!reader.Read()) break;
               correlationId = reader.GetString();
            }
            else if (reader.ValueTextEquals("op"u8))
            {
               if (!reader.Read()) break;
               if (reader.TokenType == JsonTokenType.String && reader.TryGetGuid(out var operationGuid))
               {
                  operationId = new AuditOperationId(operationGuid);
               }
            }
            else if (reader.ValueTextEquals("ip"u8))
            {
               if (!reader.Read()) break;
               clientIp = reader.GetString();
            }
            else if (reader.ValueTextEquals("ua"u8))
            {
               if (!reader.Read()) break;
               userAgent = reader.GetString();
            }
            else if (reader.ValueTextEquals("seq"u8))
            {
               if (!reader.Read()) break;
               scopeSequence = new AuditSequenceNumber(reader.GetInt64());
            }
            else if (reader.ValueTextEquals("ph"u8))
            {
               if (!reader.Read()) break;
               if (AuditHash.TryParse(reader.GetString(), CultureInfo.InvariantCulture, out var parsedPrevious))
               {
                  previousHash = parsedPrevious;
               }
            }
            else if (reader.ValueTextEquals("h"u8))
            {
               if (!reader.Read()) break;
               if (AuditHash.TryParse(reader.GetString(), CultureInfo.InvariantCulture, out var parsedHash))
               {
                  hash = parsedHash;
               }
            }
            else
            {
               if (!reader.Read()) break;

               if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
               {
                  reader.Skip();
               }
            }
         }

         if (!closed || string.IsNullOrEmpty(eventCode))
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
   }
}
