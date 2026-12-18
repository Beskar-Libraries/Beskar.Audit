using System.Globalization;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Localization;

namespace Beskar.Audit.Tests.Context;

public sealed class ContextAndLocalizationTests
{
   [Test]
   public async Task AmbientContextMergesNestedScopesAndRestoresOnDisposal()
   {
      await Assert.That(AuditAmbientContext.HasActiveScope).IsFalse();

      var opId = AuditOperationId.NewId();

      using (AuditAmbientContext.Push(actorId: "u-outer", traceId: "tr-1", clientIp: "10.0.0.1", language: "en"))
      {
         await Assert.That(AuditAmbientContext.HasActiveScope).IsTrue();

         using (var inner = AuditAmbientContext.Push(actorId: "u-inner", operationId: opId, correlationId: "cor-2", userAgent: "Beskar/1"))
         {
            var enriched = default(AuditContextData);
            AuditAmbientContextEnricher.Instance.Enrich(ref enriched);

            await Assert.That(enriched.ActorId).IsEqualTo("u-inner");
            await Assert.That(enriched.TraceId).IsEqualTo("tr-1");
            await Assert.That(enriched.CorrelationId).IsEqualTo("cor-2");
            await Assert.That(enriched.OperationId).IsEqualTo(opId);
            await Assert.That(enriched.ClientIp).IsEqualTo("10.0.0.1");
            await Assert.That(enriched.UserAgent).IsEqualTo("Beskar/1");
            await Assert.That(enriched.Language).IsEqualTo("en");

            inner.Dispose();
            inner.Dispose();
         }

         await Assert.That(AuditAmbientContext.Current.ActorId).IsEqualTo("u-outer");
         await Assert.That(AuditAmbientContext.Current.CorrelationId).IsNull();
      }

      await Assert.That(AuditAmbientContext.HasActiveScope).IsFalse();
   }

   [Test]
   public async Task AuditLanguageNormalizesNegotiatesAndFallsBackDeterministically()
   {
      await Assert.That(AuditLanguage.Normalize("  de_AT  ")).IsEqualTo("de-at");
      await Assert.That(AuditLanguage.Normalize(CultureInfo.GetCultureInfo("en-US"))).IsEqualTo("en-us");
      await Assert.That(AuditLanguage.Normalize((string?)null)).IsEqualTo(string.Empty);
      await Assert.That(AuditLanguage.Normalize((CultureInfo?)null)).IsEqualTo(string.Empty);
      await Assert.That(AuditLanguage.Normalize(new string('A', 80))).IsEqualTo(new string('a', 80));

      var shortDest = new char[2];
      await Assert.That(AuditLanguage.TryNormalize("en-US", shortDest, out var shortWritten)).IsFalse();
      await Assert.That(shortWritten).IsEqualTo(0);

      await Assert.That(AuditLanguage.GetParent("zh-hant-tw")).IsEqualTo("zh-hant");
      await Assert.That(AuditLanguage.GetParent("zh-hant")).IsEqualTo("zh");
      await Assert.That(AuditLanguage.GetParent("zh")).IsNull();
      await Assert.That(AuditLanguage.GetParent((string?)null)).IsNull();

      string[] available = ["en", "de", "pt-br"];

      await Assert.That(AuditLanguage.ResolveBest("de-CH", available)).IsEqualTo("de");
      await Assert.That(AuditLanguage.ResolveBest("fr-FR", available, defaultLanguage: "en")).IsEqualTo("en");
      await Assert.That(AuditLanguage.ResolveBest("fr-FR", available, defaultLanguage: "ja")).IsNull();
      await Assert.That(AuditLanguage.ResolveBest("en", [])).IsNull();

      var parsed = AuditLanguage.ParseAcceptLanguage("fr-CA;q=0.5, *, de-AT;q=0.9, en;q=0, de-AT;q=0.4, pt_BR;q=0.9");
      await Assert.That(parsed).IsEquivalentTo(["de-at", "pt-br", "fr-ca"]);
      await Assert.That(AuditLanguage.ParseAcceptLanguage("   ").Count).IsEqualTo(0);

      var negotiated = AuditLanguage.NegotiateAcceptLanguage("ja;q=1.0, de-AT;q=0.8, en;q=0.5", available);
      await Assert.That(negotiated).IsEqualTo("de");
   }
}
