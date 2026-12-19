using System.Globalization;
using Beskar.Audit.Localization;

namespace Beskar.Audit.Tests.Context;

public sealed class AuditLanguageEdgeTests
{
   [Test]
   public async Task ParseAcceptLanguageRejectsMalformedOutOfRangeAndZeroQualityValues()
   {
      var parsed = AuditLanguage.ParseAcceptLanguage(
         "de;q, fr;q=1.5, es;q=-0.1, it;q=NaN, pt;q=Infinity, ja;q=0, nl;q=0.6");

      await Assert.That(parsed.Count).IsEqualTo(1);
      await Assert.That(parsed[0]).IsEqualTo("nl");
   }

   [Test]
   public async Task ParseAcceptLanguageHandlesExtraParametersUppercaseQAndEmptyCommas()
   {
      var parsed = AuditLanguage.ParseAcceptLanguage(
         " , , de_AT;level=1;Q=0.7 , , fr;Q=0.9;foo=bar , * ; q=0.5 , en-US ; q=0.7 ");

      await Assert.That(parsed.Count).IsEqualTo(3);
      await Assert.That(parsed[0]).IsEqualTo("fr");
      await Assert.That(parsed[1]).IsEqualTo("de-at");
      await Assert.That(parsed[2]).IsEqualTo("en-us");
   }

   [Test]
   public async Task ParseAcceptLanguageCapsEntriesAtSixtyFourAndDeduplicates()
   {
      var parts = new List<string>(80);

      for (var i = 0; i < 80; i++)
      {
         parts.Add(string.Create(CultureInfo.InvariantCulture, $"x-{i:D2}"));
      }

      var header = string.Join(", ", parts);
      var parsed = AuditLanguage.ParseAcceptLanguage(header);

      await Assert.That(parsed.Count).IsEqualTo(64);
      await Assert.That(parsed[0]).IsEqualTo("x-00");
      await Assert.That(parsed[^1]).IsEqualTo("x-63");

      var deduped = AuditLanguage.ParseAcceptLanguage("en-US;q=0.5, EN_us;q=0.9, de;q=0.8");

      await Assert.That(deduped.Count).IsEqualTo(2);
      await Assert.That(deduped[0]).IsEqualTo("en-us");
      await Assert.That(deduped[1]).IsEqualTo("de");
   }

   [Test]
   public async Task TryNormalizeHandlesWhitespaceUnderscoresAndInsufficientDestination()
   {
      var dest = new char[16];

      await Assert.That(AuditLanguage.TryNormalize("   ".AsSpan(), dest, out var emptyWritten)).IsTrue();
      await Assert.That(emptyWritten).IsEqualTo(0);

      await Assert.That(AuditLanguage.TryNormalize("  DE_ch  ".AsSpan(), dest, out var normWritten)).IsTrue();
      await Assert.That(new string(dest, 0, normWritten)).IsEqualTo("de-ch");

      var tiny = new char[2];
      await Assert.That(AuditLanguage.TryNormalize("de-ch".AsSpan(), tiny, out var failedWritten)).IsFalse();
      await Assert.That(failedWritten).IsEqualTo(0);
   }

   [Test]
   public async Task GetParentHandlesLeadingDashSingleSegmentNullAndMultiSegmentTags()
   {
      await Assert.That(AuditLanguage.GetParent("-en")).IsNull();
      await Assert.That(AuditLanguage.GetParent("en")).IsNull();
      await Assert.That(AuditLanguage.GetParent((string?)null)).IsNull();
      await Assert.That(AuditLanguage.GetParent(string.Empty)).IsNull();
      await Assert.That(AuditLanguage.GetParent("zh-hant-tw")).IsEqualTo("zh-hant");
      await Assert.That(AuditLanguage.GetParent("zh-hant")).IsEqualTo("zh");
      await Assert.That(AuditLanguage.GetParent(ReadOnlySpan<char>.Empty).IsEmpty).IsTrue();
   }

   [Test]
   public async Task NegotiateAcceptLanguageHandlesNullEmptyAndDefaultFallback()
   {
      string[] available = ["en", "de"];

      await Assert.That(AuditLanguage.NegotiateAcceptLanguage(null, available, defaultLanguage: "de")).IsEqualTo("de");
      await Assert.That(AuditLanguage.NegotiateAcceptLanguage("   ", available, defaultLanguage: "en")).IsEqualTo("en");
      await Assert.That(AuditLanguage.NegotiateAcceptLanguage("ja, ko", available, defaultLanguage: "fr")).IsNull();
      await Assert.That(AuditLanguage.NegotiateAcceptLanguage("de-AT", [], defaultLanguage: "de")).IsNull();
      await Assert.That(() => AuditLanguage.NegotiateAcceptLanguage("en", null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task ResolveBestHandlesLongLanguageTagExceedingStackThreshold()
   {
      var longTag = "de-" + new string('x', 80);

      var resolved = AuditLanguage.ResolveBest(longTag, ["en", "de"], defaultLanguage: "en");

      await Assert.That(resolved).IsEqualTo("de");
      await Assert.That(AuditLanguage.ResolveBest(longTag, [], defaultLanguage: "en")).IsNull();
      await Assert.That(() => AuditLanguage.ResolveBest("en", null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task NormalizeHandlesCultureInfoNullAndLongSpan()
   {
      var longInput = "  ZH_" + new string('A', 90) + "  ";
      var normalized = AuditLanguage.Normalize(longInput);

      await Assert.That(normalized).IsEqualTo("zh-" + new string('a', 90));
      await Assert.That(AuditLanguage.Normalize((CultureInfo?)null)).IsEqualTo(string.Empty);
      await Assert.That(AuditLanguage.Normalize(CultureInfo.GetCultureInfo("de-DE"))).IsEqualTo("de-de");
      await Assert.That(AuditLanguage.Normalize("   ")).IsEqualTo(string.Empty);
   }
}
