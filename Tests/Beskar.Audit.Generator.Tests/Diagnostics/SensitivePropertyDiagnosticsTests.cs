extern alias Generator;

using System.Globalization;
using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using AuditGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Diagnostics;

public sealed class SensitivePropertyDiagnosticsTests
{
   [Test]
   public async Task AuditDiffUnprotectedSensitivePropertyReportsBA0007()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("sec.diff.check")]
         public sealed partial record SensitiveDiffModel(
            string Password,
            [AuditRedact] string ApiKey,
            string DisplayName);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(1);
      await Assert.That(warnings[0].GetMessage(CultureInfo.InvariantCulture)).Contains("Password");
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task IpAddressTypePropertyReportsBA0007()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using System.Net;
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("sec.ipaddress")]
         public readonly partial record struct IpAddressEvent(
            IPAddress ClientIp,
            IPAddress RemoteIp,
            [AuditHash] IPAddress ProtectedActorIp);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(2);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task NestedSensitivePropertyAtDepthTwoWarnsAndDepthThreeStops()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public sealed record Depth3Leaf(string Password);
         public sealed record Depth2Node(string UserEmail, Depth3Leaf Leaf);
         public sealed record Depth1Node(Depth2Node Inner);

         [AuditEvent("sec.depth.boundary")]
         public sealed partial record DepthBoundaryEvent(Depth1Node Root);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(1);
      await Assert.That(warnings[0].GetMessage(CultureInfo.InvariantCulture)).Contains("UserEmail");
      await Assert.That(warnings[0].GetMessage(CultureInfo.InvariantCulture)).Contains("Depth2Node");
   }

   [Test]
   public async Task CyclicSelfReferentialDtoTerminatesWithoutStackOverflow()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public sealed class TreeNode
         {
            public TreeNode? Parent { get; set; }
            public string Label { get; set; } = string.Empty;
         }

         [AuditEvent("sec.cyclic.self")]
         public sealed partial class CyclicNodeEvent
         {
            public TreeNode? Node { get; set; }
         }
         """);

      await Assert.That(result.DriverRunResult.Results[0].Exception).IsNull();
      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
   }

   [Test]
   public async Task MutuallyRecursiveDtosTerminateWithoutStackOverflow()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public sealed class NodeA
         {
            public NodeB? Other { get; set; }
            public string Password { get; set; } = string.Empty;
         }

         public sealed class NodeB
         {
            public NodeA? Back { get; set; }
         }

         [AuditEvent("sec.cyclic.mutual")]
         public sealed partial class MutualCycleEvent
         {
            public NodeA? First { get; set; }
         }
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId)
         .ToArray();

      await Assert.That(result.DriverRunResult.Results[0].Exception).IsNull();
      await Assert.That(warnings.Length).IsGreaterThanOrEqualTo(1);
   }

   [Test]
   public async Task NonStringSensitivePropertyNamesDoNotReportBA0007()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using System;
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("sec.nonstring")]
         public readonly partial record struct NonStringNamesEvent(
            int PasswordAttempts,
            bool HasEmail,
            long CreditCardCount,
            DateTimeOffset AccessTokenExpiresAt,
            Guid SecretId);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task AuditIgnoreOnOuterNestedPropertyStopsSensitiveRecursion()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public sealed record SecretBag(string Password, string ApiKey);

         [AuditEvent("sec.ignore.outer")]
         public sealed partial record IgnoredOuterEvent([AuditIgnore] SecretBag Bag);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task AuditAllowPlaintextOnOuterNestedPropertyStopsSensitiveRecursion()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public sealed record PublicContactCard(string Email, string Phone);

         [AuditEvent("sec.plaintext.outer")]
         public sealed partial record PlaintextOuterEvent([AuditAllowPlaintext] PublicContactCard Card);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task BroaderSensitiveTokenCoverageReportsBA0007ForEachToken()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("sec.tokens.all")]
         public sealed partial class SensitiveTokensEvent
         {
            public string ConnectionString { get; set; } = string.Empty;
            public string IBAN { get; set; } = string.Empty;
            public string CVV { get; set; } = string.Empty;
            public string SSN { get; set; } = string.Empty;
            public string Api_Key { get; set; } = string.Empty;
            public string RemoteIp { get; set; } = string.Empty;
            public string BearerToken { get; set; } = string.Empty;
            public string RefreshToken { get; set; } = string.Empty;
            public string AuthToken { get; set; } = string.Empty;
            public string PrivateKey { get; set; } = string.Empty;
            public string ClientSecret { get; set; } = string.Empty;
            public string TaxId { get; set; } = string.Empty;
            public string CreditCard { get; set; } = string.Empty;
            public string CardNumber { get; set; } = string.Empty;
            public string BankAccount { get; set; } = string.Empty;
            public string StreetAddress { get; set; } = string.Empty;
            public string MobileNumber { get; set; } = string.Empty;
            public string Passwd { get; set; } = string.Empty;
            public string ActorIp { get; set; } = string.Empty;
            public string SocialSecurity { get; set; } = string.Empty;
         }
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(20);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task InheritedUnprotectedSensitivePropertyReportsBA0007()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public class BaseCredentialModel
         {
            public string Password { get; init; } = string.Empty;
         }

         [AuditEvent("sec.inherited.password")]
         public sealed partial class DerivedCredentialEvent : BaseCredentialModel
         {
            public string Action { get; init; } = string.Empty;
         }
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(1);
      await Assert.That(warnings[0].GetMessage(CultureInfo.InvariantCulture)).Contains("Password");
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task NullableNestedStructUnprotectedSensitivePropertyReportsBA0007()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public readonly record struct NestedContactStruct(string Email);

         [AuditEvent("sec.nullable.struct")]
         public sealed partial class NullableContactEvent
         {
            public NestedContactStruct? Contact { get; init; }
         }
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(1);
      await Assert.That(warnings[0].GetMessage(CultureInfo.InvariantCulture)).Contains("Email");
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }
}
