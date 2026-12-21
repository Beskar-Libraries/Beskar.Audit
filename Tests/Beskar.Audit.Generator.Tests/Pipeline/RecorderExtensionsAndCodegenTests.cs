using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Generated;
using Beskar.Audit.Generator.Tests.Helpers;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Tests.Pipeline;

public sealed class RecorderExtensionsAndCodegenTests
{
   [Test]
   public async Task InternalOnlyOrNonPositionalOnlyEventsDoNotEmitRecorderExtensions()
   {
      var internalOnly = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InternalOnly;

         [AuditEvent("internal.only")]
         internal readonly partial record struct InternalPositionalEvent(string Id);
         """);

      var nonPositionalOnly = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace NonPositionalOnly;

         [AuditEvent("nonpos.only")]
         public sealed partial class NonPositionalPublicEvent
         {
            public string Id { get; set; } = string.Empty;
         }
         """);

      await Assert.That(internalOnly.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(internalOnly.GeneratedSources.ContainsKey("Beskar.Audit.EventCatalog.g.cs")).IsTrue();
      await Assert.That(internalOnly.GeneratedSources.ContainsKey("Beskar.Audit.RecorderExtensions.g.cs")).IsFalse();

      await Assert.That(nonPositionalOnly.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(nonPositionalOnly.GeneratedSources.ContainsKey("Beskar.Audit.EventCatalog.g.cs")).IsTrue();
      await Assert.That(nonPositionalOnly.GeneratedSources.ContainsKey("Beskar.Audit.RecorderExtensions.g.cs")).IsFalse();
   }

   [Test]
   public async Task PublicEventWithInternalConstructorParameterIsExcludedFromRecorderExtensions()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;

         namespace VisibilityFilter;

         internal sealed record InternalPayload(string Value);

         [AuditEvent("vis.public.ok")]
         public readonly partial record struct PublicOkEvent(string Id);

         [AuditEvent("vis.direct.internal")]
         public sealed partial record DirectInternalParamEvent
         {
            internal DirectInternalParamEvent(InternalPayload payload) => Payload = payload;
            internal InternalPayload Payload { get; }
         }

         [AuditEvent("vis.generic.internal")]
         public sealed partial class GenericInternalParamEvent
         {
            internal GenericInternalParamEvent(List<InternalPayload> items) => Items = items;
            internal List<InternalPayload> Items { get; }
         }

         [AuditEvent("vis.array.internal")]
         public sealed partial class ArrayInternalParamEvent
         {
            internal ArrayInternalParamEvent(InternalPayload[] items) => Items = items;
            internal InternalPayload[] Items { get; }
         }
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);

      var ext = result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];

      await Assert.That(ext).Contains("RecordPublicOkAsync");
      await Assert.That(ext).DoesNotContain("DirectInternalParam");
      await Assert.That(ext).DoesNotContain("GenericInternalParam");
      await Assert.That(ext).DoesNotContain("ArrayInternalParam");
   }

   [Test]
   public async Task ScopedFacadeConstructorThrowsArgumentNullExceptionWhenRecorderIsNull()
   {
      await Assert.That(static () => new GuildAuditScope(null!, "g-1")).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task FacadeStructCollisionAcrossNamespacesWithSameShortTypeNameDisambiguatesWithSuffixTwo()
   {
      const string source =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Alpha
         {
            public readonly record struct TenantKey(string Value);

            [AuditEvent("tenant.alpha.ping")]
            public readonly partial record struct TenantAlphaEvent([AuditScope("tenant")] TenantKey Key, string Note);
         }

         namespace Beta
         {
            public readonly record struct TenantKey(string Value);

            [AuditEvent("tenant.beta.ping")]
            public readonly partial record struct TenantBetaEvent([AuditScope("tenant")] TenantKey Key, string Note);
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var extSource = compiled.RunResult.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];

      await Assert.That(extSource).Contains("internal readonly struct TenantAuditScope_TenantKey");
      await Assert.That(extSource).Contains("internal readonly struct TenantAuditScope_TenantKey_2");

      var facade1Type = compiled.GetRequiredType("Beskar.Audit.Generated.TenantAuditScope_TenantKey");
      var facade2Type = compiled.GetRequiredType("Beskar.Audit.Generated.TenantAuditScope_TenantKey_2");
      var alphaKeyType = compiled.GetRequiredType("Alpha.TenantKey");
      var betaKeyType = compiled.GetRequiredType("Beta.TenantKey");

      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var alphaFacade = Activator.CreateInstance(facade1Type, recorder, Activator.CreateInstance(alphaKeyType, "a-1"))!;
      var betaFacade = Activator.CreateInstance(facade2Type, recorder, Activator.CreateInstance(betaKeyType, "b-2"))!;

      await Assert.That((string)facade1Type.GetProperty("ScopeType")!.GetValue(alphaFacade)!).IsEqualTo("tenant");
      await Assert.That((string)facade2Type.GetProperty("ScopeType")!.GetValue(betaFacade)!).IsEqualTo("tenant");
   }

   [Test]
   public async Task FacadeMethodCollisionFallsBackToUnstrippedNameAndCompilesCleanly()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Collisions
         {
            [AuditEvent("guild.a.created")]
            public readonly partial record struct GuildCreatedEvent([AuditScope("guild")] string GuildId);

            [AuditEvent("guild.b.created")]
            public readonly partial record struct CreatedEvent([AuditScope("guild")] string GuildId);
         }

         namespace CollisionsOther
         {
            [AuditEvent("guild.c.created")]
            public readonly partial record struct GuildCreatedEvent([AuditScope("guild")] string GuildId);
         }
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);

      var ext = result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];

      await Assert.That(ext).Contains("CreatedAsync(");
      await Assert.That(ext).Contains("GuildCreatedAsync(");
   }

   [Test]
   public async Task EventAndDiffCodeWithoutDotDefaultsCategoryToFullCode()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace NoDot;

         [AuditEvent("heartbeat")]
         public readonly partial record struct HeartbeatEvent(string Node);

         [AuditDiff("snapshot")]
         public sealed partial record SnapshotDiff(string Node);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);

      var eventSource = result.GeneratedSources["NoDot_HeartbeatEvent.AuditEvent.g.cs"];
      var diffSource = result.GeneratedSources["NoDot_SnapshotDiff.AuditDiff.g.cs"];

      await Assert.That(eventSource).Contains("public const string EventCategory = \"heartbeat\";");
      await Assert.That(diffSource).Contains("public const string DiffCategory = \"snapshot\";");
   }

   [Test]
   public async Task ZeroTemplateEventSupportsCultureInfoFormatMessageOverload()
   {
      const string source =
         """
         using System.Globalization;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Security;

         namespace CultureFormatOverload;

         [AuditEvent("check.notpl")]
         public readonly partial record struct UntemplatedEvent(string Actor);

         public static class UntemplatedEventDriver
         {
            public static string? FormatWithCulture(string actor)
            {
               var ev = new UntemplatedEvent(actor);
               return ev.FormatMessage(CultureInfo.InvariantCulture, DefaultAuditRedactor.Instance);
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("CultureFormatOverload.UntemplatedEventDriver");
      var formatted = (string?)driverType.GetMethod("FormatWithCulture")!.Invoke(null, ["alice"]);

      await Assert.That(formatted).IsNull();
   }

   [Test]
   public async Task NonRecordPrimaryConstructorCamelCaseParameterAttributesApplyToMetadataAndRedaction()
   {
      const string source =
         """
         using System.IO;
         using System.Text;
         using System.Text.Json;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Security;

         namespace PrimaryConstructorAttributes;

         [AuditEvent("auth.session.created")]
         public sealed partial class SessionCreatedEvent(
            [AuditActor] string actorId,
            [AuditRedact] string secretToken)
         {
            public string ActorId { get; } = actorId;
            public string SecretToken { get; } = secretToken;
         }

         public static class SessionCreatedDriver
         {
            public static (string? ActorId, string PayloadJson) Execute(string actorId, string secretToken)
            {
               var ev = new SessionCreatedEvent(actorId, secretToken);
               var metadata = ev.ExtractMetadata();

               using var stream = new MemoryStream();
               using (var writer = new Utf8JsonWriter(stream))
               {
                  writer.WriteStartObject();
                  ev.WritePayloadJson(writer, DefaultAuditRedactor.Instance, null);
                  writer.WriteEndObject();
               }

               return (metadata.ActorId, Encoding.UTF8.GetString(stream.ToArray()));
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("PrimaryConstructorAttributes.SessionCreatedDriver");
      var (actorId, payloadJson) = ((string? ActorId, string PayloadJson))driverType
         .GetMethod("Execute")!
         .Invoke(null, ["u-1", "plain-secret-value"])!;

      await Assert.That(actorId).IsEqualTo("u-1");
      await Assert.That(payloadJson).DoesNotContain("plain-secret-value");
      await Assert.That(payloadJson).Contains("\"secretToken\":\"***\"");
   }

   [Test]
   public async Task FormattableParsablePropertyRoundTripsInvariantlyUnderNonInvariantCulture()
   {
      const string source =
         """
         using System;
         using System.Diagnostics.CodeAnalysis;
         using System.Globalization;
         using System.IO;
         using System.Text;
         using System.Text.Json;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Security;

         namespace CultureFormatting;

         public readonly record struct CultureAmount(decimal Value) : IParsable<CultureAmount>, IFormattable
         {
            public static CultureAmount Parse(string s, IFormatProvider? provider)
               => new(decimal.Parse(s, NumberStyles.Number, provider));

            public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out CultureAmount result)
            {
               if (decimal.TryParse(s, NumberStyles.Number, provider, out var dec))
               {
                  result = new CultureAmount(dec);
                  return true;
               }

               result = default;
               return false;
            }

            public override string ToString()
               => Value.ToString(CultureInfo.CurrentCulture);

            public string ToString(string? format, IFormatProvider? formatProvider)
               => Value.ToString(format, formatProvider);
         }

         [AuditEvent("billing.culture.amount")]
         public readonly partial record struct CultureAmountEvent(CultureAmount Amount);

         public static class CultureAmountRoundTripDriver
         {
            public static (string Json, bool ReadOk, decimal RestoredValue) RoundTrip(decimal input)
            {
               var ev = new CultureAmountEvent(new CultureAmount(input));

               using var stream = new MemoryStream();
               using (var writer = new Utf8JsonWriter(stream))
               {
                  writer.WriteStartObject();
                  ev.WritePayloadJson(writer, DefaultAuditRedactor.Instance, null);
                  writer.WriteEndObject();
               }

               var bytes = stream.ToArray();
               var json = Encoding.UTF8.GetString(bytes);
               var ok = CultureAmountEvent.TryReadPayloadJson(bytes, out var restored, null);

               return (json, ok, restored.Amount.Value);
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("CultureFormatting.CultureAmountRoundTripDriver");
      var roundTripMethod = driverType.GetMethod("RoundTrip")!;
      var previousCulture = CultureInfo.CurrentCulture;

      try
      {
         CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("de-DE");

         var (json, readOk, restoredValue) = ((string Json, bool ReadOk, decimal RestoredValue))roundTripMethod
            .Invoke(null, [12.50m])!;

         await Assert.That(json).Contains("\"amount\":\"12.50\"");
         await Assert.That(readOk).IsTrue();
         await Assert.That(restoredValue).IsEqualTo(12.50m);
      }
      finally
      {
         CultureInfo.CurrentCulture = previousCulture;
      }
   }

   [Test]
   public async Task PositionalEventWithRequiredBodyPropertyCompilesWithoutErrors()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace PositionalRequired;

         [AuditEvent("orders.cancelled")]
         public sealed partial class OrderCancelledEvent(string orderId)
         {
            public string OrderId { get; } = orderId;

            public required string Reason { get; init; }
         }
         """);

      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(string.Join(" | ", result.CompilationDiagnostics.Select(static d => $"{d.Id}: {d.GetMessage(CultureInfo.InvariantCulture)}"))).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task ReadonlyStructWithExplicitParameterizedConstructorRoundTripsPayload()
   {
      const string source =
         """
         using System.IO;
         using System.Text.Json;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Security;

         namespace ExplicitStructCtor;

         [AuditEvent("inventory.batch.counted")]
         public readonly partial struct BatchCountedEvent
         {
            public string ActorId { get; }

            public int Count { get; }

            public BatchCountedEvent(string actorId, int count)
            {
               ActorId = actorId;
               Count = count;
            }
         }

         public static class BatchCountedRoundTripDriver
         {
            public static (bool ReadOk, string? ActorId, int Count) RoundTrip(string actorId, int count)
            {
               var ev = new BatchCountedEvent(actorId, count);

               using var stream = new MemoryStream();
               using (var writer = new Utf8JsonWriter(stream))
               {
                  writer.WriteStartObject();
                  ev.WritePayloadJson(writer, DefaultAuditRedactor.Instance, null);
                  writer.WriteEndObject();
               }

               var ok = BatchCountedEvent.TryReadPayloadJson(stream.ToArray(), out var restored, null);

               return (ok, restored.ActorId, restored.Count);
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("ExplicitStructCtor.BatchCountedRoundTripDriver");
      var (readOk, actorId, count) = ((bool ReadOk, string? ActorId, int Count))driverType
         .GetMethod("RoundTrip")!
         .Invoke(null, ["u-1", 7])!;

      await Assert.That(readOk).IsTrue();
      await Assert.That(actorId).IsEqualTo("u-1");
      await Assert.That(count).IsEqualTo(7);
   }

   [Test]
   public async Task NonStaticAuditEventNestedInsideStaticPartialClassCompilesCleanly()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace StaticOuterDemo;

         public static partial class AuditEventsContainer
         {
            [AuditEvent("static.outer.nested", Template = "Nested {Id}")]
            public readonly partial record struct NestedInStaticEvent(string Id);
         }
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources.ContainsKey("StaticOuterDemo_AuditEventsContainer_NestedInStaticEvent.AuditEvent.g.cs")).IsTrue();
   }
}
