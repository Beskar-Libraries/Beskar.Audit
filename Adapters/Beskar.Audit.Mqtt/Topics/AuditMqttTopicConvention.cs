using System.Text;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Owners;
using Beskar.Memory.Writers;

namespace Beskar.Audit.Mqtt.Topics;

/// <summary>
/// Formats deterministic, wildcard-safe hierarchical MQTT topics and subscription filters for audit records:
/// <c>{prefix}/{scopeType}/{scopeId}/{category}/{eventCode}</c> and <c>{prefix}/batch</c>.
/// </summary>
public sealed class AuditMqttTopicConvention
{
   private const int StackCharThreshold = 256;
   private const int StackByteThreshold = 384;

   private const string DefaultScopeType = "global";
   private const string DefaultScopeId = "_";
   private const string DefaultCategory = "default";

   /// <summary>Default shared convention using topic prefix <c>beskar/audit</c>.</summary>
   public static AuditMqttTopicConvention Default { get; } = new();

   /// <summary>Normalized topic root prefix without leading or trailing slashes.</summary>
   public string TopicPrefix { get; }

   /// <summary>Concrete topic used when publishing NDJSON batches as a single MQTT message.</summary>
   public string BatchTopic { get; }

   /// <summary>Pre-encoded UTF-8 bytes for <see cref="BatchTopic"/>.</summary>
   public ReadOnlyMemory<byte> BatchTopicUtf8 { get; }

   /// <summary>Creates a topic convention rooted at <paramref name="topicPrefix"/>.</summary>
   public AuditMqttTopicConvention(string topicPrefix = "beskar/audit")
   {
      TopicPrefix = NormalizePrefix(topicPrefix);
      BatchTopic = $"{TopicPrefix}/batch";
      BatchTopicUtf8 = Encoding.UTF8.GetBytes(BatchTopic);
   }

   /// <summary>Formats the concrete hierarchical MQTT topic for <paramref name="record"/>.</summary>
   public string FormatTopic(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         WriteRecordTopic(ref writer, record);
         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Formats the concrete hierarchical MQTT topic for <paramref name="record"/> directly into UTF-8 bytes.</summary>
   public byte[] FormatTopicUtf8(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         WriteRecordTopic(ref writer, record);
         var chars = writer.WrittenSpan;
         var byteCount = Encoding.UTF8.GetByteCount(chars);

         if (byteCount <= StackByteThreshold)
         {
            Span<byte> stackBytes = stackalloc byte[byteCount];
            Encoding.UTF8.GetBytes(chars, stackBytes);
            return stackBytes.ToArray();
         }

         using var byteOwner = new SpanOwner<byte>(byteCount, clearArray: false);
         Encoding.UTF8.GetBytes(chars, byteOwner.Span);
         return byteOwner.Span.ToArray();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Builds an MQTT wildcard filter matching every audit message (single and batched) under <see cref="TopicPrefix"/>.</summary>
   public string BuildAllFilter()
      => $"{TopicPrefix}/#";

   /// <summary>Builds an MQTT wildcard filter matching all single audit records belonging to <paramref name="scope"/>.</summary>
   public string BuildScopeFilter(AuditScopeKey scope)
   {
      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write(TopicPrefix.AsSpan());
         writer.Add('/');
         WriteSanitizedSegment(ref writer, scope.ScopeType.AsSpan(), DefaultScopeType.AsSpan());
         writer.Add('/');
         WriteSanitizedSegment(ref writer, scope.ScopeId.AsSpan(), DefaultScopeId.AsSpan());
         writer.Write("/#".AsSpan());

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Builds an MQTT wildcard filter matching all single audit records for <paramref name="scopeType"/> and <paramref name="scopeId"/>.</summary>
   public string BuildScopeFilter(string scopeType, string scopeId)
      => BuildScopeFilter(new AuditScopeKey(scopeType, scopeId));

   /// <summary>Builds an MQTT wildcard filter matching all audit records under <paramref name="scopeType"/>.</summary>
   public string BuildScopeTypeFilter(string scopeType)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(scopeType);

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write(TopicPrefix.AsSpan());
         writer.Add('/');
         WriteSanitizedSegment(ref writer, scopeType.AsSpan(), DefaultScopeType.AsSpan());
         writer.Write("/+/#".AsSpan());

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Builds an MQTT wildcard filter matching all single audit records in <paramref name="category"/> across all scopes.</summary>
   public string BuildCategoryFilter(string category)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(category);

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write(TopicPrefix.AsSpan());
         writer.Write("/+/+/".AsSpan());
         WriteSanitizedSegment(ref writer, category.AsSpan(), DefaultCategory.AsSpan());
         writer.Write("/#".AsSpan());

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Builds an MQTT wildcard filter matching a specific <paramref name="eventCode"/> across all scopes and categories.</summary>
   public string BuildEventCodeFilter(string eventCode)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(eventCode);

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Write(TopicPrefix.AsSpan());
         writer.Write("/+/+/+/".AsSpan());
         WriteSanitizedSegment(ref writer, eventCode.AsSpan(), "_".AsSpan());

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   /// <summary>Returns the exact topic filter matching NDJSON batch messages.</summary>
   public string BuildBatchFilter()
      => BatchTopic;

   private void WriteRecordTopic(ref BufferWriter<char> writer, AuditRecord record)
   {
      var scope = record.ScopeKey;

      writer.Write(TopicPrefix.AsSpan());
      writer.Add('/');
      WriteSanitizedSegment(ref writer, scope.ScopeType.AsSpan(), DefaultScopeType.AsSpan());
      writer.Add('/');
      WriteSanitizedSegment(ref writer, scope.ScopeId.AsSpan(), DefaultScopeId.AsSpan());
      writer.Add('/');
      WriteSanitizedSegment(ref writer, record.Category.AsSpan(), DefaultCategory.AsSpan());
      writer.Add('/');
      WriteSanitizedSegment(ref writer, record.EventCode.AsSpan(), "_".AsSpan());
   }

   private static void WriteSanitizedSegment(
      ref BufferWriter<char> writer,
      ReadOnlySpan<char> value,
      ReadOnlySpan<char> fallback)
   {
      var trimmed = value.Trim();

      if (trimmed.IsEmpty)
      {
         writer.Write(fallback);
         return;
      }

      for (var i = 0; i < trimmed.Length; i++)
      {
         var c = trimmed[i];

         switch (c)
         {
            case '%':
               writer.Write("%25".AsSpan());
               break;
            case '/':
               writer.Write("%2F".AsSpan());
               break;
            case '+':
               writer.Write("%2B".AsSpan());
               break;
            case '#':
               writer.Write("%23".AsSpan());
               break;
            case '\0':
               writer.Write("%00".AsSpan());
               break;
            default:
               writer.Add(c);
               break;
         }
      }
   }

   private static string NormalizePrefix(string topicPrefix)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(topicPrefix);

      var trimmed = topicPrefix.AsSpan();

      while (!trimmed.IsEmpty)
      {
         var next = trimmed.Trim().Trim('/');

         if (next.Length == trimmed.Length)
         {
            break;
         }

         trimmed = next;
      }

      if (trimmed.IsEmpty || trimmed.IsWhiteSpace())
      {
         throw new ArgumentException("TopicPrefix must contain at least one non-slash character.", nameof(topicPrefix));
      }

      if (trimmed.IndexOfAny('+', '#', '\0') >= 0)
      {
         throw new ArgumentException("TopicPrefix must not contain MQTT wildcards ('+', '#') or NUL characters.", nameof(topicPrefix));
      }

      if (trimmed[0] == '$')
      {
         throw new ArgumentException("TopicPrefix must not start with '$' because MQTT brokers exclude '$'-prefixed topics from wildcard subscriptions.", nameof(topicPrefix));
      }

      if (trimmed.Contains("//".AsSpan(), StringComparison.Ordinal))
      {
         throw new ArgumentException("TopicPrefix must not contain empty topic levels ('//').", nameof(topicPrefix));
      }

      return trimmed.ToString();
   }
}
