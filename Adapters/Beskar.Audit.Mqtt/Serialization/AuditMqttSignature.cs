using System.Buffers;
using System.Buffers.Binary;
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
   private const int SignatureUtf8Length = 7 + (TagSizeBytes * 2);
   private const int StackKeyThreshold = 256;
   private const int StackTopicThreshold = 256;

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

         return FormatSignatureString(mac);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(mac);
      }
   }

   /// <summary>
   /// Computes a topic-bound <c>sha256=&lt;64-hex&gt;</c> HMAC-SHA256 signature covering both
   /// <paramref name="topic"/> and <paramref name="payload"/> to prevent cross-topic replay.
   /// </summary>
   public static string ComputeSignature(
      ReadOnlySpan<char> topic,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> hmacKey)
   {
      if (hmacKey.IsEmpty)
      {
         throw new ArgumentException("HMAC key must not be empty.", nameof(hmacKey));
      }

      var topicByteCount = Encoding.UTF8.GetByteCount(topic);
      Span<byte> topicStack = stackalloc byte[StackTopicThreshold];

      using var topicOwner = topicByteCount <= topicStack.Length
         ? new SpanOwner<byte>(topicStack[..topicByteCount])
         : new SpanOwner<byte>(topicByteCount, clearArray: false);

      var topicWritten = Encoding.UTF8.GetBytes(topic, topicOwner.Span);

      return ComputeSignature(topicOwner.Span[..topicWritten], payload, hmacKey);
   }

   /// <summary>
   /// Computes a topic-bound <c>sha256=&lt;64-hex&gt;</c> HMAC-SHA256 signature covering both
   /// <paramref name="topicUtf8"/> and <paramref name="payload"/> to prevent cross-topic replay.
   /// </summary>
   public static string ComputeSignature(
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> hmacKey)
   {
      if (hmacKey.IsEmpty)
      {
         throw new ArgumentException("HMAC key must not be empty.", nameof(hmacKey));
      }

      Span<byte> mac = stackalloc byte[TagSizeBytes];

      try
      {
         ComputeTopicBoundMac(topicUtf8, payload, hmacKey, mac);

         return FormatSignatureString(mac);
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
      if (hmacKey.IsEmpty)
      {
         throw new ArgumentException("HMAC key must not be empty.", nameof(hmacKey));
      }

      if (destination.Length < SignatureUtf8Length)
      {
         throw new ArgumentException($"Destination span must be at least {SignatureUtf8Length} bytes.", nameof(destination));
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

   /// <summary>
   /// Computes a topic-bound <c>sha256=&lt;64-hex&gt;</c> HMAC-SHA256 signature covering both
   /// <paramref name="topicUtf8"/> and <paramref name="payload"/> into a UTF-8 byte buffer.
   /// </summary>
   public static void WriteSignatureUtf8(
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> hmacKey,
      Span<byte> destination)
   {
      if (hmacKey.IsEmpty)
      {
         throw new ArgumentException("HMAC key must not be empty.", nameof(hmacKey));
      }

      if (destination.Length < SignatureUtf8Length)
      {
         throw new ArgumentException($"Destination span must be at least {SignatureUtf8Length} bytes.", nameof(destination));
      }

      Span<byte> mac = stackalloc byte[TagSizeBytes];

      try
      {
         ComputeTopicBoundMac(topicUtf8, payload, hmacKey, mac);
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
      if (hmacKey.IsEmpty || signatureUtf8.Length != SignatureUtf8Length || !signatureUtf8.StartsWith("sha256="u8))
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

   /// <summary>
   /// Verifies a topic-bound UTF-8 <c>sha256=&lt;64-hex&gt;</c> signature header covering
   /// <paramref name="topic"/> and <paramref name="payload"/> in constant time.
   /// </summary>
   public static bool VerifySignature(
      ReadOnlySpan<char> topic,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> signatureUtf8,
      ReadOnlySpan<byte> hmacKey)
   {
      if (hmacKey.IsEmpty || signatureUtf8.Length != SignatureUtf8Length || !signatureUtf8.StartsWith("sha256="u8))
      {
         return false;
      }

      var topicByteCount = Encoding.UTF8.GetByteCount(topic);
      Span<byte> topicStack = stackalloc byte[StackTopicThreshold];

      using var topicOwner = topicByteCount <= topicStack.Length
         ? new SpanOwner<byte>(topicStack[..topicByteCount])
         : new SpanOwner<byte>(topicByteCount, clearArray: false);

      var topicWritten = Encoding.UTF8.GetBytes(topic, topicOwner.Span);

      return VerifySignature(topicOwner.Span[..topicWritten], payload, signatureUtf8, hmacKey);
   }

   /// <summary>
   /// Verifies a topic-bound UTF-8 <c>sha256=&lt;64-hex&gt;</c> signature header covering
   /// <paramref name="topicUtf8"/> and <paramref name="payload"/> in constant time.
   /// </summary>
   public static bool VerifySignature(
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> signatureUtf8,
      ReadOnlySpan<byte> hmacKey)
   {
      if (hmacKey.IsEmpty || signatureUtf8.Length != SignatureUtf8Length || !signatureUtf8.StartsWith("sha256="u8))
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

         ComputeTopicBoundMac(topicUtf8, payload, hmacKey, expectedMac);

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

      if (signatureHeader.Length != SignatureUtf8Length || Encoding.UTF8.GetByteCount(signatureHeader) != SignatureUtf8Length)
      {
         return false;
      }

      Span<byte> signatureBytes = stackalloc byte[SignatureUtf8Length];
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
   /// Verifies a topic-bound string <c>sha256=&lt;64-hex&gt;</c> signature header covering
   /// <paramref name="topic"/> and <paramref name="payload"/> against <paramref name="hmacSecret"/> in constant time.
   /// </summary>
   public static bool VerifySignature(
      ReadOnlySpan<char> topic,
      ReadOnlySpan<byte> payload,
      string? signatureHeader,
      string hmacSecret)
   {
      if (string.IsNullOrEmpty(signatureHeader) || string.IsNullOrEmpty(hmacSecret))
      {
         return false;
      }

      if (signatureHeader.Length != SignatureUtf8Length || Encoding.UTF8.GetByteCount(signatureHeader) != SignatureUtf8Length)
      {
         return false;
      }

      Span<byte> signatureBytes = stackalloc byte[SignatureUtf8Length];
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
         return VerifySignature(topic, payload, signatureBytes, keySpan);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(keySpan);
      }
   }

   /// <summary>
   /// Extracts the unique MQTT 5.0 user property matching <paramref name="headerNameUtf8"/> (ASCII case-insensitive)
   /// without materializing the property collection. Returns <c>false</c> if missing or duplicated.
   /// </summary>
   public static bool TryGetUserPropertyValue(
      UserPropertyCollection properties,
      ReadOnlySpan<byte> headerNameUtf8,
      out ReadOnlyMemory<byte> valueUtf8)
      => TryGetUserPropertyValue(properties, headerNameUtf8, out valueUtf8, out _);

   internal static bool TryGetUserPropertyValue(
      UserPropertyCollection properties,
      ReadOnlySpan<byte> headerNameUtf8,
      out ReadOnlyMemory<byte> valueUtf8,
      out bool isDuplicate)
   {
      valueUtf8 = ReadOnlyMemory<byte>.Empty;
      isDuplicate = false;

      if (headerNameUtf8.IsEmpty)
      {
         return false;
      }

      var matched = false;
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

         if (matched)
         {
            valueUtf8 = ReadOnlyMemory<byte>.Empty;
            isDuplicate = true;
            return false;
         }

         valueUtf8 = userProp.ValueBytes.IsSingleSegment
            ? userProp.ValueBytes.First
            : userProp.ValueBytes.ToArray();

         matched = true;
      }

      return matched;
   }

   private static void ComputeTopicBoundMac(
      ReadOnlySpan<byte> topicUtf8,
      ReadOnlySpan<byte> payload,
      ReadOnlySpan<byte> hmacKey,
      Span<byte> destinationMac)
   {
      using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, hmacKey);
      Span<byte> lengthPrefix = stackalloc byte[4];

      hmac.AppendData("beskar-mqtt-v1\n"u8);

      BinaryPrimitives.WriteInt32BigEndian(lengthPrefix, topicUtf8.Length);
      hmac.AppendData(lengthPrefix);
      hmac.AppendData(topicUtf8);

      BinaryPrimitives.WriteInt32BigEndian(lengthPrefix, payload.Length);
      hmac.AppendData(lengthPrefix);
      hmac.AppendData(payload);

      hmac.TryGetHashAndReset(destinationMac, out _);
   }

   private static string FormatSignatureString(ReadOnlySpan<byte> mac)
   {
      return string.Create(
         SignatureUtf8Length,
         mac.ToArray(),
         static (destination, tag) =>
         {
            SignaturePrefix.AsSpan().CopyTo(destination);
            Convert.TryToHexStringLower(tag, destination[SignaturePrefix.Length..], out _);
         });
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
