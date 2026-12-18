using System.Globalization;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditScopeKeyTests
{
   [Test]
   public async Task ParseAndFormatHandleGlobalUntypedAndTypedScopes()
   {
      await Assert.That(AuditScopeKey.Global.IsGlobal).IsTrue();
      await Assert.That(AuditScopeKey.Global.ToString()).IsEqualTo(AuditScopeKey.GlobalCanonicalValue);

      var parsedGlobal = AuditScopeKey.Parse("_global", CultureInfo.InvariantCulture);
      await Assert.That(parsedGlobal).IsEqualTo(AuditScopeKey.Global);

      var parsedEmpty = AuditScopeKey.Parse("   ", CultureInfo.InvariantCulture);
      await Assert.That(parsedEmpty).IsEqualTo(AuditScopeKey.Global);

      var parsedIdOnly = AuditScopeKey.Parse("42", CultureInfo.InvariantCulture);
      await Assert.That(parsedIdOnly.ScopeType).IsNull();
      await Assert.That(parsedIdOnly.ScopeId).IsEqualTo("42");
      await Assert.That(parsedIdOnly.ToString()).IsEqualTo("42");

      var parsedScoped = AuditScopeKey.Parse(" guild : 99 ", CultureInfo.InvariantCulture);
      await Assert.That(parsedScoped.ScopeType).IsEqualTo("guild");
      await Assert.That(parsedScoped.ScopeId).IsEqualTo("99");
      await Assert.That(parsedScoped.ToString(null, CultureInfo.InvariantCulture)).IsEqualTo("guild:99");

      await Assert.That(AuditScopeKey.TryParse((string?)null, CultureInfo.InvariantCulture, out _)).IsFalse();
      await Assert.That(AuditScopeKey.TryParse("guild:", CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   public async Task TryFormatHandlesExactAndInsufficientDestinations()
   {
      var globalDest = new char[7];
      var shortDest = new char[2];
      var typed = new AuditScopeKey("guild", "42");
      var untyped = new AuditScopeKey(null, "42");

      await Assert.That(AuditScopeKey.Global.TryFormat(shortDest, out var w0, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsFalse();
      await Assert.That(w0).IsEqualTo(0);

      await Assert.That(AuditScopeKey.Global.TryFormat(globalDest, out var w1, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsTrue();
      await Assert.That(new string(globalDest, 0, w1)).IsEqualTo("_global");

      var idDest = new char[2];
      await Assert.That(untyped.TryFormat(new char[1], out _, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsFalse();
      await Assert.That(untyped.TryFormat(idDest, out var w2, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsTrue();
      await Assert.That(new string(idDest, 0, w2)).IsEqualTo("42");

      var typedDest = new char[8];
      await Assert.That(typed.TryFormat(new char[7], out _, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsFalse();
      await Assert.That(typed.TryFormat(typedDest, out var w3, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture)).IsTrue();
      await Assert.That(new string(typedDest, 0, w3)).IsEqualTo("guild:42");
   }

   [Test]
   public async Task ComputeShardHashIsDeterministicAndDistinguishesScopes()
   {
      var first = new AuditScopeKey("guild", "100");
      var duplicate = new AuditScopeKey("guild", "100");
      var different = new AuditScopeKey("guild", "101");

      await Assert.That(first.ComputeShardHash()).IsEqualTo(duplicate.ComputeShardHash());
      await Assert.That(first.ComputeShardHash()).IsNotEqualTo(different.ComputeShardHash());
      await Assert.That(AuditScopeKey.Global.ComputeShardHash()).IsEqualTo(new AuditScopeKey(null, null).ComputeShardHash());
   }
}
