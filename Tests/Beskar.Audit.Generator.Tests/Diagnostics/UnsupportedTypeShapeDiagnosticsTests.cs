extern alias Generator;

using System.Globalization;
using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using AuditGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Diagnostics;

public sealed class UnsupportedTypeShapeDiagnosticsTests
{
   [Test]
   public async Task InterfaceAuditEventReportsBA0012AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("shape.interface.event")]
         public partial interface IBadEvent
         {
            string Value { get; }
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("interfaces are not supported");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task InterfaceAuditDiffReportsBA0012AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("shape.interface.diff")]
         public partial interface IBadDiff
         {
            string Value { get; }
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("interfaces are not supported");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task StaticClassAuditEventReportsBA0012AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("shape.static.event")]
         public static partial class StaticEvent
         {
            public static string Value => "x";
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("static types are not supported");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task StaticClassAuditDiffReportsBA0012AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("shape.static.diff")]
         public static partial class StaticDiff
         {
            public static string Value => "x";
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("static types are not supported");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task AbstractClassAndAbstractRecordAuditEventsReportBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("shape.abstract.class")]
         public abstract partial class AbstractClassEvent
         {
            public string Value { get; set; } = string.Empty;
         }

         [AuditEvent("shape.abstract.record")]
         public abstract partial record AbstractRecordEvent(string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(errors.All(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("abstract types are not supported"))).IsTrue();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task AbstractClassAndAbstractRecordAuditDiffsReportBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("shape.abstract.diff.class")]
         public abstract partial class AbstractClassDiff
         {
            public string Value { get; set; } = string.Empty;
         }

         [AuditDiff("shape.abstract.diff.record")]
         public abstract partial record AbstractRecordDiff(string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(errors.All(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("abstract types are not supported"))).IsTrue();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task RefStructAuditEventReportsBA0012AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("shape.refstruct.event")]
         public ref partial struct RefStructEvent
         {
            public string Value { get; set; }
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("ref struct types are not supported");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task RefStructAuditDiffReportsBA0012AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("shape.refstruct.diff")]
         public ref partial struct RefStructDiff
         {
            public string Value { get; set; }
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("ref struct types are not supported");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task GenericAuditEventAndEventNestedInsideGenericContainerReportBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("shape.generic.direct")]
         public sealed partial record DirectGenericEvent<T>(string Id, T Payload);

         public partial class GenericOuter<T>
         {
            [AuditEvent("shape.generic.nested")]
            public readonly partial record struct NestedInGenericEvent(string Id);
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(errors.All(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("generic types"))).IsTrue();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task GenericAuditDiffAndDiffNestedInsideGenericContainerReportBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("shape.generic.diff.direct")]
         public sealed partial record DirectGenericDiff<T>(string Id, T Payload);

         public partial class GenericDiffOuter<T>
         {
            [AuditDiff("shape.generic.diff.nested")]
            public sealed partial record NestedInGenericDiff(string Id);
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(errors.All(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("generic types"))).IsTrue();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task FileLocalAuditEventAndEventInFileLocalContainerReportBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("shape.file.direct")]
         file readonly partial record struct FileLocalEvent(string Id);

         file partial class FileLocalOuter
         {
            [AuditEvent("shape.file.nested")]
            public readonly partial record struct NestedInFileLocalEvent(string Id);
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(errors.All(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("file-local types are not supported"))).IsTrue();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task FileLocalAuditDiffAndDiffInFileLocalContainerReportBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("shape.file.diff.direct")]
         file sealed partial record FileLocalDiff(string Id);

         file partial class FileLocalDiffOuter
         {
            [AuditDiff("shape.file.diff.nested")]
            public sealed partial record NestedInFileLocalDiff(string Id);
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(errors.All(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("file-local types are not supported"))).IsTrue();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task PrivateProtectedAndPrivateProtectedNestedAuditEventsReportBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public partial class VisibilityOuter
         {
            [AuditEvent("shape.vis.private")]
            private readonly partial record struct PrivateNestedEvent(string Id);

            [AuditEvent("shape.vis.protected")]
            protected readonly partial record struct ProtectedNestedEvent(string Id);

            [AuditEvent("shape.vis.privateprotected")]
            private protected readonly partial record struct PrivateProtectedNestedEvent(string Id);

            private partial class PrivateContainer
            {
               [AuditEvent("shape.vis.publicinprivate")]
               public readonly partial record struct PublicInsidePrivateEvent(string Id);
            }
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnsupportedAuditTypeShapeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(4);
      await Assert.That(errors.All(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("must be at least internal"))).IsTrue();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task ProtectedInternalNestedAuditEventCompilesWithoutBA0012()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public partial class AccessibleOuter
         {
            [AuditEvent("shape.vis.protectedinternal", Template = "Event {Id}")]
            protected internal readonly partial record struct ProtectedInternalEvent(string Id);
         }
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources.ContainsKey("Sample_AccessibleOuter_ProtectedInternalEvent.AuditEvent.g.cs")).IsTrue();
   }

   [Test]
   public async Task PrivateNestedAuditDiffIsAllowedAndCompilesCleanly()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public partial class DiffHost
         {
            [AuditDiff("shape.diff.private")]
            private sealed partial record PrivateDiff(string Name, int Count);

            [AuditDiff("shape.diff.protected")]
            protected sealed partial record ProtectedDiff(string Name);

            [AuditDiff("shape.diff.privateprotected")]
            private protected sealed partial record PrivateProtectedDiff(string Name);
         }
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources.ContainsKey("Sample_DiffHost_PrivateDiff.AuditDiff.g.cs")).IsTrue();
      await Assert.That(result.GeneratedSources.ContainsKey("Sample_DiffHost_ProtectedDiff.AuditDiff.g.cs")).IsTrue();
      await Assert.That(result.GeneratedSources.ContainsKey("Sample_DiffHost_PrivateProtectedDiff.AuditDiff.g.cs")).IsTrue();
   }
}
