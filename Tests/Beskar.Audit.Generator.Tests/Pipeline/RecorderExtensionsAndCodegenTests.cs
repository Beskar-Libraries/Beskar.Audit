using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Generated;
using Beskar.Audit.Generator.Tests.Helpers;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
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

      await Assert.That(extSource).Contains("public readonly struct TenantAuditScope_TenantKey");
      await Assert.That(extSource).Contains("public readonly struct TenantAuditScope_TenantKey_2");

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
   public async Task ZeroTemplateEventDoesNotEmitCultureInfoFormatMessageOverload()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace OverloadCheck;

         [AuditEvent("check.notpl")]
         public readonly partial record struct NoTplEvent(string Actor);

         [AuditEvent("check.withtpl", Template = "{Actor}")]
         public readonly partial record struct WithTplEvent(string Actor);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources["OverloadCheck_NoTplEvent.AuditEvent.g.cs"]).DoesNotContain("CultureInfo? culture");
      await Assert.That(result.GeneratedSources["OverloadCheck_WithTplEvent.AuditEvent.g.cs"]).Contains("CultureInfo? culture");
   }

   [Test]
   public async Task NonRecordPrimaryConstructorCamelCaseParameterAttributesAreCurrentlyIgnoredDueToOrdinalMatch()
   {
      const string source =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace PrimaryCtorBug;

         [AuditEvent("bug.primary.casing")]
         public sealed partial class CamelCasePrimaryCtorEvent([AuditActor] string actorId, [AuditRedact] string token)
         {
            public string ActorId { get; } = actorId;
            public string Token { get; } = token;
         }
         """;

      var result = GeneratorTestHarness.RunGenerator(source);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);

      var generated = result.GeneratedSources["PrimaryCtorBug_CamelCasePrimaryCtorEvent.AuditEvent.g.cs"];

      await Assert.That(generated).Contains("new global::Beskar.Audit.Contracts.Primitives.AuditEventMetadata(null, null, null, null, null)");
      await Assert.That(generated).Contains("writer.WriteString(\"token\", this.Token);");
   }

   [Test]
   public async Task FormattableParsableStringUnderNonInvariantCultureCurrentlyUsesAmbientToString()
   {
      const string source =
         """
         using System;
         using System.Diagnostics.CodeAnalysis;
         using System.Globalization;
         using Beskar.Audit.Contracts.Attributes;

         namespace CultureBug;

         public readonly record struct CultureAmount(decimal Value) : IParsable<CultureAmount>, ISpanFormattable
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

            public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format, IFormatProvider? provider)
               => Value.TryFormat(destination, out charsWritten, format, provider);
         }

         [AuditEvent("bug.culture.amount")]
         public readonly partial record struct CultureAmountEvent(CultureAmount Amount);
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);
      var amountType = compiled.GetRequiredType("CultureBug.CultureAmount");
      var eventType = compiled.GetRequiredType("CultureBug.CultureAmountEvent");

      var generated = compiled.RunResult.GeneratedSources["CultureBug_CultureAmountEvent.AuditEvent.g.cs"];

      await Assert.That(generated).Contains("this.Amount.ToString()");

      var previousCulture = CultureInfo.CurrentCulture;

      try
      {
         CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("de-DE");

         var amount = Activator.CreateInstance(amountType, 12.50m)!;
         var ev = Activator.CreateInstance(eventType, amount)!;

         using var stream = new MemoryStream();
         using (var writer = new System.Text.Json.Utf8JsonWriter(stream))
         {
            writer.WriteStartObject();
            eventType.GetMethod("WritePayloadJson")!.Invoke(ev, [writer, DefaultAuditRedactor.Instance, null]);
            writer.WriteEndObject();
         }

         var json = Encoding.UTF8.GetString(stream.ToArray());

         await Assert.That(json).Contains("12,50");
      }
      finally
      {
         CultureInfo.CurrentCulture = previousCulture;
      }
   }

   [Test]
   public async Task PositionalEventWithRequiredExtraPropertyCurrentlyProducesCompilationErrorInRecorderExtensions()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace ReqPosBug;

         [AuditEvent("bug.req.positional")]
         public sealed partial record PositionalWithRequiredEvent(string Id)
         {
            public required string Extra { get; init; }
         }
         """);

      await Assert.That(result.CompilationDiagnostics.Any(static d => d.Id == "CS9035")).IsTrue();
   }

   [Test]
   public async Task ReadonlyStructWithExplicitNonPrimaryConstructorCurrentlyDropsPropertiesOnTryReadPayloadJson()
   {
      const string source =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace StructCtorBug;

         [AuditEvent("bug.struct.explicitctor")]
         public readonly partial struct ExplicitCtorStructEvent
         {
            public string Actor { get; }

            public ExplicitCtorStructEvent(string actor)
               => Actor = actor;
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);
      var eventType = compiled.GetRequiredType("StructCtorBug.ExplicitCtorStructEvent");
      var generated = compiled.RunResult.GeneratedSources["StructCtorBug_ExplicitCtorStructEvent.AuditEvent.g.cs"];

      await Assert.That(generated).Contains("value = new ExplicitCtorStructEvent {  };");
      await Assert.That(eventType).IsNotNull();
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
