using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Strongly-typed lowercase hexadecimal SHA-256 audit chain digest with constant-time equality comparison.
/// </summary>
[JsonConverter(typeof(AuditHashJsonConverter))]
public readonly record struct AuditHash : ISpanFormattable, ISpanParsable<AuditHash>
{
   private readonly string? _value;

   /// <summary>Raw binary length of a SHA-256 hash in bytes.</summary>
   public const int ByteLength = 32;

   /// <summary>Hexadecimal character length of a SHA-256 hash.</summary>
   public const int HexLength = 64;

   /// <summary>Genesis all-zero digest anchoring the start of every scope's hash chain.</summary>
   public static AuditHash Genesis { get; } = new(new string('0', HexLength));

   /// <summary>Empty uncomputed hash sentinel.</summary>
   public static AuditHash Empty { get; } = default;

   /// <summary>Normalized 64-character lowercase hexadecimal hash string, or empty when unset.</summary>
   public string Value => _value ?? string.Empty;

   /// <summary>Gets whether this hash has not been computed.</summary>
   public bool IsEmpty => string.IsNullOrEmpty(_value);

   /// <summary>Gets whether this hash equals the all-zero genesis digest.</summary>
   public bool IsGenesis => Equals(Genesis);

   private AuditHash(string normalizedHex)
   {
      _value = normalizedHex;
   }

   /// <summary>Creates an <see cref="AuditHash"/> from a 32-byte SHA-256 digest span.</summary>
   public static AuditHash FromBytes(ReadOnlySpan<byte> digest)
   {
      if (digest.Length != ByteLength)
      {
         throw new ArgumentException($"Digest must be exactly {ByteLength} bytes.", nameof(digest));
      }

      return new AuditHash(Convert.ToHexStringLower(digest));
   }

   /// <summary>Decodes this hexadecimal digest into a 32-byte destination span.</summary>
   public bool TryWriteBytes(Span<byte> destination)
   {
      if (IsEmpty || destination.Length < ByteLength)
      {
         return false;
      }

      var status = Convert.FromHexString(Value.AsSpan(), destination, out _, out var bytesWritten);
      return status == OperationStatus.Done && bytesWritten == ByteLength;
   }

   /// <summary>Performs a constant-time equality comparison between two digests.</summary>
   public bool Equals(AuditHash other)
   {
      var left = Value.AsSpan();
      var right = other.Value.AsSpan();

      if (left.IsEmpty && right.IsEmpty)
      {
         return true;
      }

      if (left.Length != right.Length)
      {
         return false;
      }

      return CryptographicOperations.FixedTimeEquals(
         MemoryMarshal.AsBytes(left),
         MemoryMarshal.AsBytes(right));
   }

   /// <inheritdoc />
   public override int GetHashCode()
      => StringComparer.Ordinal.GetHashCode(Value);

   /// <inheritdoc />
   public override string ToString()
      => Value;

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
      var span = Value.AsSpan();

      if (destination.Length < span.Length)
      {
         charsWritten = 0;
         return false;
      }

      span.CopyTo(destination);
      charsWritten = span.Length;
      return true;
   }

   /// <inheritdoc />
   public static AuditHash Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);

      return Parse(s.AsSpan(), provider);
   }

   /// <inheritdoc />
   public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out AuditHash result)
   {
      if (s is null)
      {
         result = default;
         return false;
      }

      return TryParse(s.AsSpan(), provider, out result);
   }

   /// <inheritdoc />
   public static AuditHash Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
   {
      if (!TryParse(s, provider, out var result))
      {
         throw new FormatException($"Value must be a {HexLength}-character hexadecimal SHA-256 digest.");
      }

      return result;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out AuditHash result)
   {
      if (s.Length != HexLength)
      {
         result = default;
         return false;
      }

      Span<char> normalized = stackalloc char[HexLength];

      for (var i = 0; i < HexLength; i++)
      {
         var ch = s[i];

         if (ch is >= '0' and <= '9' or >= 'a' and <= 'f')
         {
            normalized[i] = ch;
         }
         else if (ch is >= 'A' and <= 'F')
         {
            normalized[i] = (char)(ch + ('a' - 'A'));
         }
         else
         {
            result = default;
            return false;
         }
      }

      result = new AuditHash(new string(normalized));
      return true;
   }
}
