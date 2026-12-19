using System.Globalization;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditScopeKeyEdgeTests
{
   [Test]
   public async Task DeconstructReturnsNormalizedScopeTypeAndScopeId()
   {
      var typed = new AuditScopeKey("  tenant  ", "  t-42  ");
      var (scopeType, scopeId) = typed;

      await Assert.That(scopeType).IsEqualTo("tenant");
      await Assert.That(scopeId).IsEqualTo("t-42");

      var (globalType, globalId) = AuditScopeKey.Global;

      await Assert.That(globalType).IsNull();
      await Assert.That(globalId).IsNull();
   }

   [Test]
   public async Task ParseNullThrowsArgumentNullException()
   {
      await Assert.That(() => AuditScopeKey.Parse((string)null!, CultureInfo.InvariantCulture))
         .Throws<ArgumentNullException>();
   }

   [Test]
   public async Task ParseColonPrefixedValueProducesUntypedScope()
   {
      var parsed = AuditScopeKey.Parse(":id", CultureInfo.InvariantCulture);

      await Assert.That(parsed.IsGlobal).IsFalse();
      await Assert.That(parsed.ScopeType).IsNull();
      await Assert.That(parsed.ScopeId).IsEqualTo("id");
      await Assert.That(parsed.ToString()).IsEqualTo("id");
   }

   [Test]
   public async Task ParseMultipleColonsKeepsRemainderInScopeId()
   {
      var parsed = AuditScopeKey.Parse("a:b:c", CultureInfo.InvariantCulture);

      await Assert.That(parsed.ScopeType).IsEqualTo("a");
      await Assert.That(parsed.ScopeId).IsEqualTo("b:c");
      await Assert.That(parsed.ToString()).IsEqualTo("a:b:c");
   }

   [Test]
   public async Task ConstructorTrimsWhitespaceAndNormalizesBlankTypeToUntyped()
   {
      var untyped = new AuditScopeKey("   ", "  item-1  ");

      await Assert.That(untyped.IsGlobal).IsFalse();
      await Assert.That(untyped.ScopeType).IsNull();
      await Assert.That(untyped.ScopeId).IsEqualTo("item-1");
   }

   [Test]
   public async Task EqualityIsOrdinalCaseSensitive()
   {
      var lower = new AuditScopeKey("tenant", "abc");
      var upperType = new AuditScopeKey("Tenant", "abc");
      var upperId = new AuditScopeKey("tenant", "ABC");

      await Assert.That(lower.Equals(upperType)).IsFalse();
      await Assert.That(lower.Equals(upperId)).IsFalse();
      await Assert.That(lower.Equals(AuditScopeKey.Global)).IsFalse();
      await Assert.That(AuditScopeKey.Global.Equals(lower)).IsFalse();
   }

   [Test]
   public async Task ComputeShardHashDiffersBetweenTypedAndUntypedScopes()
   {
      var typed = new AuditScopeKey("guild", "42");
      var untyped = new AuditScopeKey(null, "42");

      await Assert.That(typed.ComputeShardHash()).IsNotEqualTo(untyped.ComputeShardHash());
      await Assert.That(untyped.ComputeShardHash()).IsNotEqualTo(AuditScopeKey.Global.ComputeShardHash());
   }

   [Test]
   public async Task ParseSpanThrowsFormatExceptionWhenIdIsMissing()
   {
      await Assert.That(() => AuditScopeKey.Parse("tenant:   ".AsSpan(), CultureInfo.InvariantCulture))
         .Throws<FormatException>();
   }
}
