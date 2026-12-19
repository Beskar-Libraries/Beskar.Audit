using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditJsonConvertersTests
{
   [Test]
   public async Task AuditCursorConverterRoundTripsValidCursor()
   {
      var timestamp = new DateTimeOffset(2026, 7, 10, 14, 22, 33, TimeSpan.Zero);
      var original = AuditCursor.From(timestamp, AuditRecordId.NewId(timestamp));

      var json = JsonSerializer.Serialize(original);
      var restored = JsonSerializer.Deserialize<AuditCursor>(json);

      await Assert.That(json).IsEqualTo($"\"{original}\"");
      await Assert.That(restored).IsEqualTo(original);
   }

   [Test]
   public async Task AuditCursorConverterThrowsJsonExceptionOnNonStringToken()
   {
      await Assert.That(() => JsonSerializer.Deserialize<AuditCursor>("12345")).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<AuditCursor>("true")).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<AuditCursor>("{}")).Throws<JsonException>();
   }

   [Test]
   public async Task AuditCursorConverterThrowsJsonExceptionOnNullTokenForNonNullableValue()
   {
      await Assert.That(() => JsonSerializer.Deserialize<AuditCursor>("null")).Throws<JsonException>();
   }

   [Test]
   public async Task AuditCursorConverterDeserializesNullForNullableCursor()
   {
      var result = JsonSerializer.Deserialize<AuditCursor?>("null");

      await Assert.That(result).IsNull();
   }

   [Test]
   public async Task AuditCursorConverterThrowsJsonExceptionOnInvalidCursorString()
   {
      await Assert.That(() => JsonSerializer.Deserialize<AuditCursor>("\"not-a-cursor\"")).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<AuditCursor>("\"\"")).Throws<JsonException>();
   }

   [Test]
   public async Task AuditHashConverterRoundTripsValidHashAndNormalizesCase()
   {
      var uppercase = new string('B', AuditHash.HexLength);
      var restored = JsonSerializer.Deserialize<AuditHash>($"\"{uppercase}\"");

      await Assert.That(restored.Value).IsEqualTo(new string('b', AuditHash.HexLength));
      await Assert.That(JsonSerializer.Serialize(restored)).IsEqualTo($"\"{restored.Value}\"");
   }

   [Test]
   public async Task AuditHashConverterDeserializesNullTokenToEmptyHash()
   {
      var restored = JsonSerializer.Deserialize<AuditHash>("null");

      await Assert.That(restored).IsEqualTo(AuditHash.Empty);
      await Assert.That(restored.IsEmpty).IsTrue();
   }

   [Test]
   public async Task AuditHashConverterDeserializesEmptyStringToEmptyHash()
   {
      var restored = JsonSerializer.Deserialize<AuditHash>("\"\"");

      await Assert.That(restored).IsEqualTo(AuditHash.Empty);
      await Assert.That(restored.IsEmpty).IsTrue();
   }

   [Test]
   public async Task AuditHashConverterThrowsJsonExceptionOnNonStringToken()
   {
      await Assert.That(() => JsonSerializer.Deserialize<AuditHash>("42")).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<AuditHash>("false")).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<AuditHash>("[]")).Throws<JsonException>();
   }

   [Test]
   public async Task AuditHashConverterThrowsJsonExceptionOnInvalidHexString()
   {
      await Assert.That(() => JsonSerializer.Deserialize<AuditHash>("\"deadbeef\"")).Throws<JsonException>();
      await Assert.That(() => JsonSerializer.Deserialize<AuditHash>($"\"{new string('z', AuditHash.HexLength)}\"")).Throws<JsonException>();
   }

   [Test]
   public async Task AuditHashConverterWritesEmptyStringForEmptyHash()
   {
      var json = JsonSerializer.Serialize(AuditHash.Empty);

      await Assert.That(json).IsEqualTo("\"\"");
   }

   [Test]
   public async Task AuditHashConverterRoundTripsGenesisHash()
   {
      var json = JsonSerializer.Serialize(AuditHash.Genesis);
      var restored = JsonSerializer.Deserialize<AuditHash>(json);

      await Assert.That(restored).IsEqualTo(AuditHash.Genesis);
      await Assert.That(restored.ToString(null, CultureInfo.InvariantCulture)).IsEqualTo(AuditHash.Genesis.Value);
   }
}
