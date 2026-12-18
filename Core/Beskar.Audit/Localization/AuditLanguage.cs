using System.Globalization;
using Beskar.Memory.Owners;

namespace Beskar.Audit.Localization;

/// <summary>
/// Zero-regex, NativeAOT-safe BCP-47 language normalization, parent-culture fallback,
/// and HTTP <c>Accept-Language</c> negotiation helpers.
/// </summary>
public static class AuditLanguage
{
   private const int StackCharThreshold = 64;
   private const int MaxAcceptLanguageEntries = 64;

   /// <summary>Normalizes a BCP-47 language tag (for example, <c>"de_AT"</c> to <c>"de-at"</c>).</summary>
   public static string Normalize(string? language)
      => string.IsNullOrWhiteSpace(language) ? string.Empty : Normalize(language.AsSpan());

   /// <summary>Normalizes a <see cref="CultureInfo"/> into a lowercase BCP-47 language tag.</summary>
   public static string Normalize(CultureInfo? culture)
      => culture is null ? string.Empty : Normalize(culture.Name.AsSpan());

   /// <summary>Normalizes a BCP-47 language tag span into a lowercase hyphen-separated string.</summary>
   public static string Normalize(ReadOnlySpan<char> language)
   {
      var trimmed = language.Trim();

      if (trimmed.IsEmpty)
      {
         return string.Empty;
      }

      Span<char> stackBuffer = stackalloc char[StackCharThreshold];
      using var owner = trimmed.Length <= stackBuffer.Length
         ? new SpanOwner<char>(stackBuffer[..trimmed.Length])
         : new SpanOwner<char>(trimmed.Length, clearArray: false);

      TryNormalize(trimmed, owner.Span, out var written);
      return new string(owner.Span[..written]);
   }

   /// <summary>Normalizes <paramref name="language"/> directly into <paramref name="destination"/> without heap allocation.</summary>
   public static bool TryNormalize(ReadOnlySpan<char> language, Span<char> destination, out int charsWritten)
   {
      var trimmed = language.Trim();

      if (trimmed.IsEmpty)
      {
         charsWritten = 0;
         return true;
      }

      if (destination.Length < trimmed.Length)
      {
         charsWritten = 0;
         return false;
      }

      for (var i = 0; i < trimmed.Length; i++)
      {
         var ch = trimmed[i];
         destination[i] = ch == '_' ? '-' : char.ToLowerInvariant(ch);
      }

      charsWritten = trimmed.Length;
      return true;
   }

   /// <summary>Walks one level up a BCP-47 tag (for example, <c>"zh-hant-tw"</c> to <c>"zh-hant"</c>).</summary>
   public static string? GetParent(string? normalizedLanguage)
   {
      if (string.IsNullOrEmpty(normalizedLanguage))
      {
         return null;
      }

      var parent = GetParent(normalizedLanguage.AsSpan());
      return parent.IsEmpty ? null : parent.ToString();
   }

   /// <summary>Slices one level up a BCP-47 tag span without allocating.</summary>
   public static ReadOnlySpan<char> GetParent(ReadOnlySpan<char> normalizedLanguage)
   {
      if (normalizedLanguage.IsEmpty)
      {
         return [];
      }

      var dashIndex = normalizedLanguage.LastIndexOf('-');
      return dashIndex > 0 ? normalizedLanguage[..dashIndex] : [];
   }

   /// <summary>
   /// Resolves the best matching language from <paramref name="availableNormalizedLanguages"/>
   /// using BCP-47 parent fallback (<c>de-at</c> -> <c>de</c> -> <paramref name="defaultLanguage"/>).
   /// </summary>
   public static string? ResolveBest(
      string? requestedLanguage,
      IReadOnlyCollection<string> availableNormalizedLanguages,
      string? defaultLanguage = "en")
   {
      ArgumentNullException.ThrowIfNull(availableNormalizedLanguages);

      if (availableNormalizedLanguages.Count == 0)
      {
         return null;
      }

      if (TryResolveSpan(requestedLanguage.AsSpan(), availableNormalizedLanguages, out var matched))
      {
         return matched;
      }

      if (TryResolveSpan(defaultLanguage.AsSpan(), availableNormalizedLanguages, out matched))
      {
         return matched;
      }

      return null;
   }

   /// <summary>
   /// Negotiates the best supported language from an HTTP <c>Accept-Language</c> header with BCP-47 fallback.
   /// </summary>
   public static string? NegotiateAcceptLanguage(
      string? headerValue,
      IReadOnlyCollection<string> availableNormalizedLanguages,
      string? defaultLanguage = "en")
   {
      ArgumentNullException.ThrowIfNull(availableNormalizedLanguages);

      if (availableNormalizedLanguages.Count == 0)
      {
         return null;
      }

      var ranked = ParseAcceptLanguage(headerValue);

      for (var i = 0; i < ranked.Count; i++)
      {
         if (TryResolveSpan(ranked[i].AsSpan(), availableNormalizedLanguages, out var matched))
         {
            return matched;
         }
      }

      return TryResolveSpan(defaultLanguage.AsSpan(), availableNormalizedLanguages, out var fallback)
         ? fallback
         : null;
   }

   /// <summary>
   /// Parses an HTTP <c>Accept-Language</c> header into normalized BCP-47 tags ordered by descending quality weight.
   /// </summary>
   public static IReadOnlyList<string> ParseAcceptLanguage(string? headerValue)
      => string.IsNullOrWhiteSpace(headerValue) ? [] : ParseAcceptLanguage(headerValue.AsSpan());

   /// <summary>
   /// Parses an HTTP <c>Accept-Language</c> header span into normalized BCP-47 tags ordered by descending quality weight.
   /// </summary>
   public static IReadOnlyList<string> ParseAcceptLanguage(ReadOnlySpan<char> headerValue)
   {
      var remaining = headerValue.Trim();

      if (remaining.IsEmpty)
      {
         return [];
      }

      var entries = new List<(string Tag, double Quality, int Index)>();
      var index = 0;

      while (!remaining.IsEmpty && entries.Count < MaxAcceptLanguageEntries)
      {
         var commaIndex = remaining.IndexOf(',');
         ReadOnlySpan<char> part;

         if (commaIndex >= 0)
         {
            part = remaining[..commaIndex].Trim();
            remaining = remaining[(commaIndex + 1)..];
         }
         else
         {
            part = remaining.Trim();
            remaining = [];
         }

         if (part.IsEmpty)
         {
            index++;
            continue;
         }

         var semicolonIndex = part.IndexOf(';');
         var rawTag = semicolonIndex >= 0 ? part[..semicolonIndex].Trim() : part;

         if (rawTag.IsEmpty || rawTag.Equals("*", StringComparison.Ordinal))
         {
            index++;
            continue;
         }

         var quality = semicolonIndex >= 0 ? ParseQuality(part[(semicolonIndex + 1)..]) : 1.0;

         if (quality > 0.0)
         {
            var normalized = Normalize(rawTag);

            if (!string.IsNullOrEmpty(normalized))
            {
               entries.Add((normalized, quality, index));
            }
         }

         index++;
      }

      if (entries.Count == 0)
      {
         return [];
      }

      entries.Sort(static (left, right) =>
      {
         var qualityComparison = right.Quality.CompareTo(left.Quality);
         return qualityComparison != 0 ? qualityComparison : left.Index.CompareTo(right.Index);
      });

      var seen = new HashSet<string>(entries.Count, StringComparer.Ordinal);
      var result = new List<string>(entries.Count);

      for (var i = 0; i < entries.Count; i++)
      {
         var tag = entries[i].Tag;

         if (seen.Add(tag))
         {
            result.Add(tag);
         }
      }

      return result;
   }

   private static double ParseQuality(ReadOnlySpan<char> parameters)
   {
      var quality = 1.0;
      var remaining = parameters;

      while (!remaining.IsEmpty)
      {
         var semicolonIndex = remaining.IndexOf(';');
         ReadOnlySpan<char> segment;

         if (semicolonIndex >= 0)
         {
            segment = remaining[..semicolonIndex].Trim();
            remaining = remaining[(semicolonIndex + 1)..];
         }
         else
         {
            segment = remaining.Trim();
            remaining = [];
         }

         if (segment.IsEmpty)
         {
            continue;
         }

         var equalsIndex = segment.IndexOf('=');

         if (equalsIndex < 0)
         {
            if (segment.Equals("q", StringComparison.OrdinalIgnoreCase))
            {
               return -1.0;
            }

            continue;
         }

         var key = segment[..equalsIndex].Trim();

         if (!key.Equals("q", StringComparison.OrdinalIgnoreCase))
         {
            continue;
         }

         var rawValue = segment[(equalsIndex + 1)..].Trim();

         if (!double.TryParse(rawValue, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var parsed)
            || !double.IsFinite(parsed)
            || parsed is < 0.0 or > 1.0)
         {
            return -1.0;
         }

         quality = parsed;
      }

      return quality;
   }

   private static bool TryResolveSpan(
      ReadOnlySpan<char> requested,
      IReadOnlyCollection<string> availableNormalizedLanguages,
      out string? matched)
   {
      var trimmed = requested.Trim();

      if (trimmed.IsEmpty)
      {
         matched = null;
         return false;
      }

      Span<char> stackBuffer = stackalloc char[StackCharThreshold];
      using var owner = trimmed.Length <= stackBuffer.Length
         ? new SpanOwner<char>(stackBuffer[..trimmed.Length])
         : new SpanOwner<char>(trimmed.Length, clearArray: false);

      TryNormalize(trimmed, owner.Span, out var written);
      ReadOnlySpan<char> current = owner.Span[..written];

      while (!current.IsEmpty)
      {
         if (TryFindOrdinal(availableNormalizedLanguages, current, out matched))
         {
            return true;
         }

         current = GetParent(current);
      }

      matched = null;
      return false;
   }

   private static bool TryFindOrdinal(
      IReadOnlyCollection<string> available,
      ReadOnlySpan<char> candidate,
      out string? matched)
   {
      foreach (var item in available)
      {
         if (item.AsSpan().Equals(candidate, StringComparison.Ordinal))
         {
            matched = item;
            return true;
         }
      }

      matched = null;
      return false;
   }
}
