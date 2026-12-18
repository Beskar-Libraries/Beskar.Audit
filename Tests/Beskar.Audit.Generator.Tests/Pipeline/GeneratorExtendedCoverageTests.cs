using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Tests.Pipeline;

public sealed class GeneratorExtendedCoverageTests
{
   [Test]
   public async Task GeneratorCoversExoticClrTypesAllRedactionModesNestedTypesAndEscapedTemplates()
   {
      const string Source = """
         using System;
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;

         [assembly: AuditSupportedLanguages("en", "de", "fr", DefaultLanguage = "en")]

         namespace Exotic.Audit;

         public enum ExoticStatus : byte
         {
            Active = 1,
            Suspended = 2
         }

         public sealed partial class OuterContainer
         {
            [AuditEvent(
               "exotic.full",
               Category = "exotic",
               Severity = AuditSeverity.Notice,
               Template = "Line1\nLine2\r\t\"Quote\"\\Backslash {{literal}} {Amount} {Actor}")]
            [AuditTemplate("de", "DE: {Actor} -> {Amount}")]
            [AuditTemplate("fr", "FR: {Actor} -> {Amount}")]
            public readonly partial record struct NestedExoticEvent(
               [property: AuditScope("tenant")] string TenantId,
               [property: AuditActor] string Actor,
               [property: AuditTarget] string Target,
               [property: AuditSubject] string Subject,
               sbyte SByteVal,
               ushort UShortVal,
               uint UIntVal,
               ulong ULongVal,
               char CharVal,
               TimeSpan SpanVal,
               DateOnly DateOnlyVal,
               TimeOnly TimeOnlyVal,
               Uri UriVal,
               Version VersionVal,
               byte[] BytesVal,
               ReadOnlyMemory<byte> MemVal,
               ExoticStatus Status,
               ExoticStatus? NullableStatus,
               decimal Amount,
               [property: AuditRedact(AuditRedactionMode.Remove)] string RemovedSecret,
               [property: AuditRedact(AuditRedactionMode.Hash)] string HashedSecret,
               [property: AuditRedact(AuditRedactionMode.Last4)] string CardNumber,
               [property: AuditRedact(AuditRedactionMode.Email)] string Email,
               [property: AuditHash] int HashedNumber,
               [property: AuditPersonalData] DateOnly PersonalBirthDate,
               [property: AuditIgnore] string IgnoredField,
               [property: AuditPropertyName("custom_tag")] string Tag);
         }

         [AuditDiff("exotic.diff", Category = "exotic", ScopeType = "tenant")]
         public sealed partial class ExoticDiffClass
         {
            public sbyte SByteVal { get; set; }
            public ushort UShortVal { get; set; }
            public uint UIntVal { get; set; }
            public ulong ULongVal { get; set; }
            public char CharVal { get; set; }
            public TimeSpan SpanVal { get; set; }
            public DateOnly DateOnlyVal { get; set; }
            public TimeOnly TimeOnlyVal { get; set; }
            public byte[]? BytesVal { get; set; }
            public ExoticStatus Status { get; set; }
            public List<int>? Numbers { get; set; }

            [AuditRedact(AuditRedactionMode.Remove)]
            public string? RemovedSecret { get; set; }

            [AuditRedact(AuditRedactionMode.Hash)]
            public string? HashedSecret { get; set; }

            [AuditHash]
            public long HashedAccount { get; set; }

            [AuditPersonalData]
            public string? PersonalName { get; set; }

            [AuditIgnore]
            public string? Ignored { get; set; }
         }
         """;

      var result = GeneratorTestHarness.RunGenerator(Source);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Severity == DiagnosticSeverity.Error)
         .Concat(result.CompilationDiagnostics)
         .ToList();

      await Assert.That(string.Join('\n', errors.Select(static d => $"{d.Id}: {d.GetMessage()}"))).IsEqualTo(string.Empty);
      await Assert.That(result.GeneratedSources.Count).IsGreaterThanOrEqualTo(3);

      var combined = string.Join('\n', result.GeneratedSources.Values);
      await Assert.That(combined).Contains("custom_tag");
      await Assert.That(combined).Contains("partial class OuterContainer");
      await Assert.That(combined).DoesNotContain("\"ignoredField\"");
      await Assert.That(combined).DoesNotContain("\"ignored\"");
   }
}
