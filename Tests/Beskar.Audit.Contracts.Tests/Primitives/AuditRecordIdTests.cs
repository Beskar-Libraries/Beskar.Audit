using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditRecordIdTests
{
   [Test]
   public async Task NewIdWithIdenticalTimestampProducesStrictlyIncreasingUuidV7Values()
   {
      var fixedUtc = new DateTimeOffset(2026, 6, 15, 12, 30, 0, TimeSpan.Zero);

      var previous = AuditRecordId.NewId(fixedUtc);
      var (prevVersion, prevVariant) = ReadUuidHeader(previous);

      await Assert.That(prevVersion).IsEqualTo(7);
      await Assert.That(prevVariant).IsEqualTo(2);

      for (var i = 0; i < 256; i++)
      {
         var current = AuditRecordId.NewId(fixedUtc);
         var (version, variant) = ReadUuidHeader(current);

         await Assert.That(version).IsEqualTo(7);
         await Assert.That(variant).IsEqualTo(2);
         await Assert.That(previous.CompareTo(current)).IsLessThan(0);
         await Assert.That(string.CompareOrdinal(previous.Value.ToString("D"), current.Value.ToString("D"))).IsLessThan(0);

         previous = current;
      }
   }

   [Test]
   public async Task NewIdRemainsMonotonicAcrossInterleavedTimestamps()
   {
      var t1 = new DateTimeOffset(2026, 1, 10, 8, 0, 0, TimeSpan.Zero);
      var t2 = new DateTimeOffset(2026, 8, 20, 16, 0, 0, TimeSpan.Zero);

      var a1 = AuditRecordId.NewId(t1);
      var b1 = AuditRecordId.NewId(t2);
      var a2 = AuditRecordId.NewId(t1);
      var b2 = AuditRecordId.NewId(t2);

      await Assert.That(a1.CompareTo(a2)).IsLessThan(0);
      await Assert.That(b1.CompareTo(b2)).IsLessThan(0);
      await Assert.That(a2.CompareTo(b1)).IsLessThan(0);
   }

   private static (int Version, int Variant) ReadUuidHeader(AuditRecordId id)
   {
      Span<byte> bytes = stackalloc byte[16];
      id.Value.TryWriteBytes(bytes, bigEndian: true, out _);

      return (bytes[6] >> 4, bytes[8] >> 6);
   }
}
