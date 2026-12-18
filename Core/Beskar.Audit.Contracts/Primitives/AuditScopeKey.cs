using System.Diagnostics.CodeAnalysis;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Normalized partition and ownership key pairing a scope type and scope identifier (for example, <c>guild:42</c>).
/// </summary>
public readonly record struct AuditScopeKey(string? ScopeType, string? ScopeId)
   : ISpanFormattable, ISpanParsable<AuditScopeKey>
{
   /// <summary>Canonical string representation used when an audit record is unscoped.</summary>
   public const string GlobalCanonicalValue = "_global";

   /// <summary>Represents the unscoped global partition.</summary>
   public static AuditScopeKey Global { get; } = new(null, null);

   /// <summary>Gets whether this key represents the unscoped global partition.</summary>
   public bool IsGlobal => string.IsNullOrWhiteSpace(ScopeId);

   /// <summary>Computes a deterministic, allocation-free FNV-1a 32-bit hash suitable for shard partitioning.</summary>
   public uint ComputeShardHash()
   {
      if (IsGlobal)
      {
         return ComputeFnv1a(GlobalCanonicalValue.AsSpan(), 2166136261u);
      }

      var hash = 2166136261u;

      if (!string.IsNullOrWhiteSpace(ScopeType))
      {
         hash = ComputeFnv1a(ScopeType.AsSpan(), hash);
         hash = (hash ^ ':') * 16777619u;
      }

      return ComputeFnv1a(ScopeId.AsSpan(), hash);
   }

   /// <inheritdoc />
   public override string ToString()
   {
      if (IsGlobal)
      {
         return GlobalCanonicalValue;
      }

      if (string.IsNullOrWhiteSpace(ScopeType))
      {
         return ScopeId!;
      }

      return $"{ScopeType}:{ScopeId}";
   }

   /// <inheritdoc />
   public string ToString(string? format, IFormatProvider? formatProvider)
      => ToString();

   /// <inheritdoc />
   public bool TryFormat(
      Span<char> destination,
      out int charsWritten,
      ReadOnlySpan<char> format,
      IFormatProvider? provider)
   {
      if (IsGlobal)
      {
         var globalSpan = GlobalCanonicalValue.AsSpan();
         if (destination.Length < globalSpan.Length)
         {
            charsWritten = 0;
            return false;
         }

         globalSpan.CopyTo(destination);
         charsWritten = globalSpan.Length;
         return true;
      }

      var idSpan = ScopeId.AsSpan();

      if (string.IsNullOrWhiteSpace(ScopeType))
      {
         if (destination.Length < idSpan.Length)
         {
            charsWritten = 0;
            return false;
         }

         idSpan.CopyTo(destination);
         charsWritten = idSpan.Length;
         return true;
      }

      var typeSpan = ScopeType.AsSpan();
      var required = typeSpan.Length + 1 + idSpan.Length;

      if (destination.Length < required)
      {
         charsWritten = 0;
         return false;
      }

      typeSpan.CopyTo(destination);
      destination[typeSpan.Length] = ':';

      idSpan.CopyTo(destination[(typeSpan.Length + 1)..]);
      charsWritten = required;
      return true;
   }

   /// <inheritdoc />
   public static AuditScopeKey Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);

      return Parse(s.AsSpan(), provider);
   }

   /// <inheritdoc />
   public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out AuditScopeKey result)
   {
      if (s is null)
      {
         result = default;
         return false;
      }

      return TryParse(s.AsSpan(), provider, out result);
   }

   /// <inheritdoc />
   public static AuditScopeKey Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
   {
      TryParse(s, provider, out var result);
      return result;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out AuditScopeKey result)
   {
      var trimmed = s.Trim();

      if (trimmed.IsEmpty || trimmed.Equals(GlobalCanonicalValue.AsSpan(), StringComparison.Ordinal))
      {
         result = Global;
         return true;
      }

      var separatorIndex = trimmed.IndexOf(':');

      if (separatorIndex < 0)
      {
         result = new AuditScopeKey(null, trimmed.ToString());
         return true;
      }

      var typeSpan = trimmed[..separatorIndex].Trim();
      var idSpan = trimmed[(separatorIndex + 1)..].Trim();

      if (idSpan.IsEmpty)
      {
         result = Global;
         return false;
      }

      result = new AuditScopeKey(
         typeSpan.IsEmpty ? null : typeSpan.ToString(),
         idSpan.ToString());
      return true;
   }

   private static uint ComputeFnv1a(ReadOnlySpan<char> span, uint hash)
   {
      for (var i = 0; i < span.Length; i++)
      {
         hash ^= span[i];
         hash *= 16777619u;
      }

      return hash;
   }
}
