using System.Buffers.Text;
using System.Globalization;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Memory.Extensions;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditCursorTests
{
   [Test]
   public async Task CursorRoundTripsTimestampAndRecordIdWithoutLoss()
   {
      var timestamp = new DateTimeOffset(2026, 6, 15, 12, 30, 45, TimeSpan.Zero);
      var recordId = AuditRecordId.NewId(timestamp);
      var cursor = AuditCursor.From(timestamp, recordId);
      var encoded = cursor.ToString();

      await Assert.That(encoded.Length).IsEqualTo(AuditCursor.EncodedCharLength);
      await Assert.That(cursor.OccurredAtUtc).IsEqualTo(timestamp);

      var parsed = AuditCursor.Parse(encoded, CultureInfo.InvariantCulture);

      await Assert.That(parsed).IsEqualTo(cursor);
      await Assert.That(AuditCursor.TryParse($"  {encoded}  ", CultureInfo.InvariantCulture, out var trimmed)).IsTrue();
      await Assert.That(trimmed).IsEqualTo(cursor);

      var shortBuffer = new char[10];
      await Assert.That(cursor.TryFormat(shortBuffer, out var shortWritten, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsFalse();
      await Assert.That(shortWritten).IsEqualTo(0);
   }

   [Test]
   public async Task CursorRejectsMalformedAndOutOfRangeValues()
   {
      await Assert.That(AuditCursor.TryParse((string?)null, CultureInfo.InvariantCulture, out _)).IsFalse();
      await Assert.That(AuditCursor.TryParse("too-short", CultureInfo.InvariantCulture, out _)).IsFalse();
      await Assert.That(AuditCursor.TryParse(new string('!', AuditCursor.EncodedCharLength), CultureInfo.InvariantCulture, out _)).IsFalse();
      await Assert.That(() => AuditCursor.Parse("invalid", CultureInfo.InvariantCulture)).Throws<FormatException>();

      var negativeRaw = new byte[AuditCursor.RawByteLength];
      (-1L).WriteBigEndian(negativeRaw);
      var negativeEncoded = Base64Url.EncodeToString(negativeRaw);

      await Assert.That(AuditCursor.TryParse(negativeEncoded, CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   public async Task TypedIdsSequenceNumbersAndChainHeadsBehaveCorrectly()
   {
      var fixedTime = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
      var recordId = AuditRecordId.NewId(fixedTime);
      var checkpointId = AuditCheckpointId.NewId(fixedTime);
      var alertId = AuditAlertId.NewId(fixedTime);
      var operationId = AuditOperationId.NewId(fixedTime);

      await Assert.That(recordId.HasValue).IsTrue();
      await Assert.That(recordId.IsEmpty).IsFalse();
      await Assert.That(AuditRecordId.Empty.IsEmpty).IsTrue();
      await Assert.That(recordId.TryWriteBytes(new byte[16])).IsTrue();
      await Assert.That(checkpointId.Value).IsNotEqualTo(Guid.Empty);
      await Assert.That(alertId.Value).IsNotEqualTo(Guid.Empty);
      await Assert.That(operationId.Value).IsNotEqualTo(Guid.Empty);

      await Assert.That(AuditSequenceNumber.Genesis.IsGenesis).IsTrue();
      await Assert.That(AuditSequenceNumber.First.IsGenesis).IsFalse();
      await Assert.That(AuditSequenceNumber.Genesis.Next()).IsEqualTo(AuditSequenceNumber.First);
      await Assert.That(AuditChainHead.Genesis.IsGenesis).IsTrue();

      var overflow = new AuditSequenceNumber(long.MaxValue);
      await Assert.That(() => overflow.Next()).Throws<OverflowException>();
   }
}
