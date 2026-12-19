using System.Buffers.Text;
using System.Globalization;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Extensions;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditCursorEdgeTests
{
   [Test]
   public async Task ConstructorRejectsTicksAboveDateTimeOffsetMaxValue()
   {
      var id = AuditRecordId.NewId(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
      var aboveMax = DateTimeOffset.MaxValue.UtcTicks + 1;

      await Assert.That(() => new AuditCursor(aboveMax, id)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task TryParseRejectsEncodedTicksAboveDateTimeOffsetMaxValue()
   {
      var raw = new byte[AuditCursor.RawByteLength];
      (DateTimeOffset.MaxValue.UtcTicks + 1).WriteBigEndian(raw);
      var encoded = Base64Url.EncodeToString(raw);

      await Assert.That(AuditCursor.TryParse(encoded, CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   public async Task DeconstructReturnsExactTicksAndRecordId()
   {
      var timestamp = new DateTimeOffset(2026, 8, 20, 15, 45, 10, TimeSpan.Zero);
      var recordId = AuditRecordId.NewId(timestamp);
      var cursor = AuditCursor.From(timestamp, recordId);

      var (ticks, id) = cursor;

      await Assert.That(ticks).IsEqualTo(timestamp.UtcTicks);
      await Assert.That(id).IsEqualTo(recordId);
   }

   [Test]
   public async Task ToStringWithFormatAndInvariantCultureMatchesDefaultToString()
   {
      var timestamp = new DateTimeOffset(2026, 8, 20, 15, 45, 10, TimeSpan.Zero);
      var cursor = AuditCursor.From(timestamp, AuditRecordId.NewId(timestamp));

      var formatted = cursor.ToString("G", CultureInfo.InvariantCulture);

      await Assert.That(formatted).IsEqualTo(cursor.ToString());
   }

   [Test]
   public async Task ParseSpanOverloadSucceedsAndThrowsOnInvalidSpan()
   {
      var timestamp = new DateTimeOffset(2026, 8, 20, 15, 45, 10, TimeSpan.Zero);
      var cursor = AuditCursor.From(timestamp, AuditRecordId.NewId(timestamp));
      var text = cursor.ToString();

      var parsed = AuditCursor.Parse(text.AsSpan(), CultureInfo.InvariantCulture);

      await Assert.That(parsed).IsEqualTo(cursor);
      await Assert.That(() => AuditCursor.Parse("invalid".AsSpan(), CultureInfo.InvariantCulture)).Throws<FormatException>();
   }

   [Test]
   public async Task ParseNullStringThrowsArgumentNullException()
   {
      await Assert.That(() => AuditCursor.Parse((string)null!, CultureInfo.InvariantCulture)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task FromNormalizesNonUtcOffsetToUtcTicks()
   {
      var offsetTime = new DateTimeOffset(2026, 8, 20, 18, 0, 0, TimeSpan.FromHours(3));
      var utcEquivalent = new DateTimeOffset(2026, 8, 20, 15, 0, 0, TimeSpan.Zero);
      var recordId = AuditRecordId.NewId(utcEquivalent);

      var fromOffset = AuditCursor.From(offsetTime, recordId);
      var fromUtc = AuditCursor.From(utcEquivalent, recordId);

      await Assert.That(fromOffset).IsEqualTo(fromUtc);
      await Assert.That(fromOffset.OccurredAtUtc).IsEqualTo(utcEquivalent);
      await Assert.That(fromOffset.OccurredAtUtc.Offset).IsEqualTo(TimeSpan.Zero);
   }

   [Test]
   public async Task TryFormatWritesExactEncodedLengthToSufficientBuffer()
   {
      var timestamp = new DateTimeOffset(2026, 8, 20, 15, 45, 10, TimeSpan.Zero);
      var cursor = AuditCursor.From(timestamp, AuditRecordId.NewId(timestamp));
      var buffer = new char[AuditCursor.EncodedCharLength + 4];

      var ok = cursor.TryFormat(buffer, out var written, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture);

      await Assert.That(ok).IsTrue();
      await Assert.That(written).IsEqualTo(AuditCursor.EncodedCharLength);
      await Assert.That(new string(buffer, 0, written)).IsEqualTo(cursor.ToString());
   }
}
