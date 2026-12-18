using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Tests.Enums;

public sealed class ContractEnumsTests
{
   [Test]
   public async Task AuditSeverityFastEnumMembersRoundTripCleanly()
   {
      var values = AuditSeverity.GetAllValues();
      var names = AuditSeverity.GetAllNames();

      await Assert.That(values.Length).IsEqualTo(6);
      await Assert.That(names.Length).IsEqualTo(6);

      for (var i = 0; i < values.Length; i++)
      {
         var value = values[i];
         var name = value.ToFastString();

         await Assert.That(value.IsFastDefined()).IsTrue();
         await Assert.That(AuditSeverity.TryFastParseExact(name, out var exact)).IsTrue();
         await Assert.That(exact).IsEqualTo(value);
         await Assert.That(AuditSeverity.TryFastParseCase(name.ToLowerInvariant(), out var insensitive)).IsTrue();
         await Assert.That(insensitive).IsEqualTo(value);
      }

      var invalid = (AuditSeverity)250;

      await Assert.That(invalid.IsFastDefined()).IsFalse();
      await Assert.That(AuditSeverity.TryFastParseExact("Unknown", out _)).IsFalse();
      await Assert.That(AuditSeverity.TryFastParseCase(null, out _)).IsFalse();
   }

   [Test]
   public async Task AllContractEnumsExposeDefinedValuesAndRejectInvalidValues()
   {
      await Assert.That(AuditRedactionMode.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(((AuditRedactionMode)255).IsFastDefined()).IsFalse();

      await Assert.That(AuditSortDirection.GetAllValues().Length).IsEqualTo(2);
      await Assert.That(AuditSortDirection.Ascending.IsFastDefined()).IsTrue();
      await Assert.That(((AuditSortDirection)99).IsFastDefined()).IsFalse();

      await Assert.That(AuditHashChainMode.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(((AuditHashChainMode)99).IsFastDefined()).IsFalse();

      await Assert.That(AuditChainFailureReason.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(AuditChainFailureReason.HashMismatch.ToFastString()).IsEqualTo("HashMismatch");

      await Assert.That(AuditCheckpointAlgorithm.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(AuditCheckpointAlgorithm.TryFastParseCase("hmacsha256", out var alg)).IsTrue();
      await Assert.That(alg).IsEqualTo(AuditCheckpointAlgorithm.HmacSha256);

      await Assert.That(AuditOperationStatus.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(AuditExportFormat.GetAllValues().Length).IsEqualTo(3);
      await Assert.That(AuditOverflowPolicy.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(AuditFailurePolicy.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(AuditRuleGroupBy.GetAllValues().Length).IsGreaterThan(0);
      await Assert.That(AuditEntityReferenceKind.GetAllValues().Length).IsGreaterThan(0);
   }
}
