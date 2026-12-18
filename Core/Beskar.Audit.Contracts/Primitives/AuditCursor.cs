using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text.Json.Serialization;
using Beskar.Memory.Extensions;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Opaque URL-safe keyset pagination cursor encoding <c>(OccurredAtUtcTicks, RecordId)</c> without intermediate allocations.
/// </summary>
[JsonConverter(typeof(AuditCursorJsonConverter))]
public readonly record struct AuditCursor : ISpanFormattable, ISpanParsable<AuditCursor>
{
   /// <summary>Binary payload size in bytes (<c>8</c> timestamp ticks + <c>16</c> UUID bytes).</summary>
   public const int RawByteLength = 24;

   /// <summary>Fixed character length of the URL-safe Base64 encoded cursor.</summary>
   public const int EncodedCharLength = 32;

   /// <summary>UTC timestamp ticks encoded in this cursor.</summary>
   public long OccurredAtUtcTicks { get; }

   /// <summary>Audit record identifier encoded as the tie-breaker in this cursor.</summary>
   public AuditRecordId RecordId { get; }

   /// <summary>Gets the UTC timestamp represented by this cursor.</summary>
   public DateTimeOffset OccurredAtUtc => new(OccurredAtUtcTicks, TimeSpan.Zero);

   /// <summary>Creates a cursor validating that <paramref name="occurredAtUtcTicks"/> is within valid UTC bounds.</summary>
   public AuditCursor(long occurredAtUtcTicks, AuditRecordId recordId)
   {
      if (occurredAtUtcTicks < DateTimeOffset.MinValue.UtcTicks || occurredAtUtcTicks > DateTimeOffset.MaxValue.UtcTicks)
      {
         throw new ArgumentOutOfRangeException(
            nameof(occurredAtUtcTicks),
            "Cursor timestamp ticks must be within valid DateTimeOffset UTC bounds.");
      }

      OccurredAtUtcTicks = occurredAtUtcTicks;
      RecordId = recordId;
   }

   /// <summary>Deconstructs this cursor into its UTC ticks and record identifier.</summary>
   public void Deconstruct(out long occurredAtUtcTicks, out AuditRecordId recordId)
   {
      occurredAtUtcTicks = OccurredAtUtcTicks;
      recordId = RecordId;
   }

   /// <summary>Creates a cursor from a UTC timestamp and audit record identifier.</summary>
   public static AuditCursor From(DateTimeOffset occurredAtUtc, AuditRecordId recordId)
      => new(occurredAtUtc.UtcTicks, recordId);

   /// <inheritdoc />
   public override string ToString()
   {
      return string.Create(EncodedCharLength, this, static (destination, cursor) =>
      {
         cursor.TryFormat(destination, out _, ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture);
      });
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
      if (destination.Length < EncodedCharLength)
      {
         charsWritten = 0;
         return false;
      }

      Span<byte> raw = stackalloc byte[RawByteLength];
      OccurredAtUtcTicks.WriteBigEndian(raw);
      RecordId.TryWriteBytes(raw.Slice(8, 16));

      charsWritten = Base64Url.EncodeToChars(raw, destination);
      return charsWritten == EncodedCharLength;
   }

   /// <inheritdoc />
   public static AuditCursor Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);

      return Parse(s.AsSpan(), provider);
   }

   /// <inheritdoc />
   public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out AuditCursor result)
   {
      if (s is null)
      {
         result = default;
         return false;
      }

      return TryParse(s.AsSpan(), provider, out result);
   }

   /// <inheritdoc />
   public static AuditCursor Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
   {
      if (!TryParse(s, provider, out var result))
      {
         throw new FormatException("Invalid Beskar.Audit keyset cursor.");
      }

      return result;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out AuditCursor result)
   {
      var trimmed = s.Trim();

      if (trimmed.Length != EncodedCharLength)
      {
         result = default;
         return false;
      }

      Span<byte> raw = stackalloc byte[RawByteLength];

      var status = Base64Url.DecodeFromChars(trimmed, raw, out _, out var bytesWritten);

      if (status != OperationStatus.Done || bytesWritten != RawByteLength)
      {
         result = default;
         return false;
      }

      ReadOnlySpan<byte> readOnlyRaw = raw;
      var ticks = readOnlyRaw.ReadBigEndian<long>(out _);
      var id = new AuditRecordId(new Guid(readOnlyRaw.Slice(8, 16)));

      if (ticks < DateTimeOffset.MinValue.UtcTicks || ticks > DateTimeOffset.MaxValue.UtcTicks)
      {
         result = default;
         return false;
      }

      result = new AuditCursor(ticks, id);
      return true;
   }
}
