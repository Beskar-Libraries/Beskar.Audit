using System.Globalization;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditHashTests
{
   [Test]
   public async Task FromBytesAndTryWriteBytesRoundTripExactDigest()
   {
      byte[] raw =
      [
         0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
         0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
         0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
         0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01
      ];

      var hash = AuditHash.FromBytes(raw);
      var decoded = new byte[AuditHash.ByteLength];

      await Assert.That(hash.IsEmpty).IsFalse();
      await Assert.That(hash.IsGenesis).IsFalse();
      await Assert.That(hash.Value.Length).IsEqualTo(AuditHash.HexLength);
      await Assert.That(hash.TryWriteBytes(decoded)).IsTrue();
      await Assert.That(decoded).IsEquivalentTo(raw);

      var shortBuffer = new byte[16];
      await Assert.That(hash.TryWriteBytes(shortBuffer)).IsFalse();
      await Assert.That(AuditHash.Empty.TryWriteBytes(decoded)).IsFalse();
   }

   [Test]
   public async Task FromBytesRejectsWrongLength()
   {
      await Assert.That(() => AuditHash.FromBytes(new byte[31])).Throws<ArgumentException>();
      await Assert.That(() => AuditHash.FromBytes(new byte[33])).Throws<ArgumentException>();
   }

   [Test]
   public async Task ParseNormalizesUppercaseAndRejectsMalformedInputs()
   {
      var upper = new string('A', AuditHash.HexLength);
      var lower = new string('a', AuditHash.HexLength);

      var parsed = AuditHash.Parse(upper, CultureInfo.InvariantCulture);

      await Assert.That(parsed.Value).IsEqualTo(lower);
      await Assert.That(parsed.Equals(AuditHash.Parse(lower.AsSpan(), CultureInfo.InvariantCulture))).IsTrue();
      await Assert.That(parsed.GetHashCode()).IsEqualTo(AuditHash.Parse(lower, CultureInfo.InvariantCulture).GetHashCode());

      await Assert.That(AuditHash.TryParse((string?)null, CultureInfo.InvariantCulture, out _)).IsFalse();
      await Assert.That(AuditHash.TryParse("short", CultureInfo.InvariantCulture, out _)).IsFalse();
      await Assert.That(AuditHash.TryParse(new string('G', AuditHash.HexLength), CultureInfo.InvariantCulture, out _)).IsFalse();
      await Assert.That(() => AuditHash.Parse("not-hex", CultureInfo.InvariantCulture)).Throws<FormatException>();
   }

   [Test]
   public async Task GenesisEmptyEqualityAndTryFormatBehaveCorrectly()
   {
      await Assert.That(AuditHash.Genesis.IsGenesis).IsTrue();
      await Assert.That(AuditHash.Genesis.IsEmpty).IsFalse();
      await Assert.That(AuditHash.Empty.IsEmpty).IsTrue();
      await Assert.That(AuditHash.Empty.IsGenesis).IsFalse();
      await Assert.That(AuditHash.Empty.Equals(default)).IsTrue();
      await Assert.That(AuditHash.Empty.Equals(AuditHash.Genesis)).IsFalse();

      var small = new char[10];
      var exact = new char[AuditHash.HexLength];

      await Assert.That(AuditHash.Genesis.TryFormat(small, out var smallWritten, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsFalse();
      await Assert.That(smallWritten).IsEqualTo(0);
      await Assert.That(AuditHash.Genesis.TryFormat(exact, out var written, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsTrue();
      await Assert.That(written).IsEqualTo(AuditHash.HexLength);
      await Assert.That(new string(exact)).IsEqualTo(AuditHash.Genesis.ToString(null, CultureInfo.InvariantCulture));
   }
}
