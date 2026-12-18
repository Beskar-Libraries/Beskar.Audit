using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditScopeKeyAndHashEdgeTests
{
   [Test]
   public async Task GlobalScopeKeysWithEmptyOrWhitespaceScopeIdAreEqualAndProtectLegalHolds()
   {
      var typedGlobal = new AuditScopeKey("guild", null);
      var whitespaceGlobal = new AuditScopeKey("guild", "   ");

      await Assert.That(typedGlobal.IsGlobal).IsTrue();
      await Assert.That(whitespaceGlobal.IsGlobal).IsTrue();
      await Assert.That(typedGlobal).IsEqualTo(AuditScopeKey.Global);
      await Assert.That(whitespaceGlobal).IsEqualTo(AuditScopeKey.Global);
      await Assert.That(typedGlobal.GetHashCode()).IsEqualTo(AuditScopeKey.Global.GetHashCode());

      var policy = new AuditRetentionPolicy().PlaceLegalHold(AuditScopeKey.Global);
      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero)),
         OccurredAtUtc = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero),
         EventCode = "guild.global",
         EventVersion = 1,
         Category = "guild",
         Severity = AuditSeverity.Trace,
         ScopeType = "guild",
         ScopeId = null
      };

      await Assert.That(policy.IsUnderLegalHold(record.ScopeKey)).IsTrue();
      await Assert.That(policy.IsExpired(record, new DateTimeOffset(2026, 5, 1, 0, 0, 0, TimeSpan.Zero))).IsFalse();
   }

   [Test]
   public async Task ParseThrowsFormatExceptionOnMalformedScopeString()
   {
      await Assert.That(() => AuditScopeKey.Parse("guild:", CultureInfo.InvariantCulture)).Throws<FormatException>();
      await Assert.That(() => AuditScopeKey.Parse(":", CultureInfo.InvariantCulture)).Throws<FormatException>();
   }

   [Test]
   public async Task EmptyHashValueIsEmptyStringNotNull()
   {
      await Assert.That(AuditHash.Empty.Value).IsNotNull();
      await Assert.That(AuditHash.Empty.Value).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task AuditHashRoundTripsThroughSystemTextJson()
   {
      var original = AuditHash.Parse(new string('a', 64), CultureInfo.InvariantCulture);

      var json = JsonSerializer.Serialize(original);
      var restored = JsonSerializer.Deserialize<AuditHash>(json);

      await Assert.That(restored).IsEqualTo(original);
   }

   [Test]
   public async Task AddRawJsonWithInvalidJsonDoesNotCorruptWriterState()
   {
      var buffer = new ArrayBufferWriter<byte>();

      using (var jsonWriter = new Utf8JsonWriter(buffer))
      {
         jsonWriter.WriteStartObject();
         var extra = new AuditExtraFieldsWriter(jsonWriter);

         try
         {
            extra.AddRawJson("bad", "not-valid-json"u8);
         }
         catch (JsonException)
         {
         }

         extra.Add("ok", "yes");
         jsonWriter.WriteEndObject();
         jsonWriter.Flush();
      }

      var text = Encoding.UTF8.GetString(buffer.WrittenSpan);

      await Assert.That(text).IsEqualTo("""{"ok":"yes"}""");
   }
}
