using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Mqtt.Protocol.Collections;
using Beskar.Mqtt.Protocol.Enums;

namespace Beskar.Audit.Mqtt.Serialization;

/// <summary>
/// Constant-time HMAC-SHA256 signing and verification helpers for MQTT audit payloads transmitted over MQTT 5.0.
/// </summary>
public static class AuditMqttSignature
{
   private const string SignaturePrefix = "sha256=";
   private const int TagSizeBytes = 32;
   private const int StackKeyThreshold = 256;

   /// <summary>Computes a <c>sha256=&lt;64-hex&gt;</c> HMAC-SHA256 signature over <paramref name="payload"/>.</summary>
   public static string ComputeSignature(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> hmacKey)
   {
      if (hmacKey.IsEmpty)
      {
         throw new ArgumentException("HMAC key must not be empty.", nameof(hmacKey));
      }

      Span<byte> mac = stackalloc byte[TagSizeBytes];

      try
      {
         HMACSHA256.HashData(hmacKey, payload, mac);

         return string.Create(
            SignaturePrefix.Length + (TagSizeBytes * 2),
            mac.ToArray(),
            static (destination, tag) =>
            {
               SignaturePrefix.AsSpan().CopyTo(destination);
               Convert.TryToHexStringLower(tag, destination[SignaturePrefix.Length..], out _);
            });
      }
      finally
      {
         CryptographicOperations.ZeroMemory(mac);
      }
   }

   /// <summary>Computes a <c>sha256=&lt;64-hex&gt;</c> HMAC-SHA256 signature into a UTF-8 byte buffer.</summary>
   public static void WriteSignatureUtf8(
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> hmacKey,
      Span<byte> destination)
   {
      const int requiredLength = 7 + (TagSizeBytes * 2);

      if (destination.Length < requiredLength)
      {
         throw new ArgumentException($"Destination span must be at least {requiredLength} bytes.", nameof(destination));
      }

      Span<byte> mac = stackalloc byte[TagSizeBytes];

      try
      {
         HMACSHA256.HashData(hmacKey, payload, mac);
         "sha256="u8.CopyTo(destination);
         Convert.TryToHexStringLower(mac, destination[7..], out _);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(mac);
      }
   }

   /// <summary>Verifies a UTF-8 <c>sha256=&lt;64-hex&gt;</c> signature header in constant time.</summary>
   public static bool VerifySignature(
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> signatureUtf8,
      ReadOnlySpan<byte> hmacKey)
   {
      if (hmacKey.IsEmpty || signatureUtf8.Length != 7 + (TagSizeBytes * 2))
      {
         return false;
      }

      if (!signatureUtf8.StartsWith("sha256="u8))
      {
         return false;
      }

      Span<byte> providedMac = stackalloc byte[TagSizeBytes];
      Span<byte> expectedMac = stackalloc byte[TagSizeBytes];

      try
      {
         if (Convert.FromHexString(signatureUtf8[7..], providedMac, out _, out var decoded) != OperationStatus.Done
            || decoded != TagSizeBytes)
         {
            return false;
         }

         HMACSHA256.HashData(hmacKey, payload, expectedMac);

         return CryptographicOperations.FixedTimeEquals(providedMac, expectedMac);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(providedMac);
         CryptographicOperations.ZeroMemory(expectedMac);
      }
   }

   /// <summary>Verifies a string <c>sha256=&lt;64-hex&gt;</c> signature header against <paramref name="hmacSecret"/> in constant time.</summary>
   public static bool VerifySignature(
      ReadOnlySpan<byte> payload,
      string? signatureHeader,
      string hmacSecret)
   {
      if (string.IsNullOrEmpty(signatureHeader) || string.IsNullOrEmpty(hmacSecret))
      {
         return false;
      }

      if (signatureHeader.Length != SignaturePrefix.Length + (TagSizeBytes * 2))
      {
         return false;
      }

      Span<byte> signatureBytes = stackalloc byte[SignaturePrefix.Length + (TagSizeBytes * 2)];
      var encodedSigLength = Encoding.UTF8.GetBytes(signatureHeader.AsSpan(), signatureBytes);

      if (encodedSigLength != signatureBytes.Length)
      {
         return false;
      }

      var keyByteCount = Encoding.UTF8.GetByteCount(hmacSecret);
      Span<byte> keyStack = stackalloc byte[StackKeyThreshold];
      using var keyOwner = keyByteCount <= keyStack.Length
         ? new SpanOwner<byte>(keyStack[..keyByteCount])
         : new SpanOwner<byte>(keyByteCount, clearArray: false);

      var keySpan = keyOwner.Span;

      try
      {
         Encoding.UTF8.GetBytes(hmacSecret.AsSpan(), keySpan);
         return VerifySignature(payload, signatureBytes, keySpan);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(keySpan);
      }
   }

   /// <summary>
   /// Extracts the first MQTT 5.0 user property matching <paramref name="headerNameUtf8"/> (ASCII case-insensitive)
   /// without materializing the property collection.
   /// </summary>
   public static bool TryGetUserPropertyValue(
      UserPropertyCollection properties,
      ReadOnlySpan<byte> headerNameUtf8,
      out ReadOnlyMemory<byte> valueUtf8)
   {
      valueUtf8 = ReadOnlyMemory<byte>.Empty;

      if (headerNameUtf8.IsEmpty)
      {
         return false;
      }

      var enumerator = properties.GetDirectEnumerator();

      while (enumerator.MoveNext())
      {
         var current = enumerator.Current;

         if (current.Identifier != PropertyIdentifier.UserProperty)
         {
            continue;
         }

         var userProp = current.AsUserProperty();

         if (!SequenceEqualsAsciiIgnoreCase(userProp.KeyBytes, headerNameUtf8))
         {
            continue;
         }

         valueUtf8 = userProp.ValueBytes.IsSingleSegment
            ? userProp.ValueBytes.First
            : userProp.ValueBytes.ToArray();

         return true;
      }

      return false;
   }

   private static bool SequenceEqualsAsciiIgnoreCase(
      ReadOnlySequence<byte> sequence,
      ReadOnlySpan<byte> target)
   {
      if (sequence.Length != target.Length)
      {
         return false;
      }

      if (sequence.IsSingleSegment)
      {
         return SpanEqualsAsciiIgnoreCase(sequence.FirstSpan, target);
      }

      var offset = 0;

      foreach (var segment in sequence)
      {
         var span = segment.Span;

         if (!SpanEqualsAsciiIgnoreCase(span, target.Slice(offset, span.Length)))
         {
            return false;
         }

         offset += span.Length;
      }

      return true;
   }

   private static bool SpanEqualsAsciiIgnoreCase(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
   {
      for (var i = 0; i < left.Length; i++)
      {
         var a = left[i];
         var b = right[i];

         if (a == b)
         {
            continue;
         }

         if (a is >= (byte)'A' and <= (byte)'Z')
         {
            a = (byte)(a + 32);
         }

         if (b is >= (byte)'A' and <= (byte)'Z')
         {
            b = (byte)(b + 32);
         }

         if (a != b)
         {
            return false;
         }
      }

      return true;
   }
}
