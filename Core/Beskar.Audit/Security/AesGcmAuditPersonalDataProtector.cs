using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Memory.Owners;

namespace Beskar.Audit.Security;

/// <summary>
/// AES-256-GCM authenticated envelope protector enabling GDPR crypto-shredding per data subject.
/// Format: <c>enc:v1:&lt;subjectId&gt;:&lt;base64(nonce12 | tag16 | ciphertext)&gt;</c>.
/// </summary>
public sealed class AesGcmAuditPersonalDataProtector(
   IAuditSubjectKeyStore keyStore,
   string erasedPlaceholder = "[ERASED]") : IAuditPersonalDataProtector
{
   private const string Prefix = "enc:v1:";
   private const string DefaultSubjectId = "_default";

   private const int NonceSizeBytes = 12;
   private const int TagSizeBytes = 16;
   private const int HeaderSizeBytes = NonceSizeBytes + TagSizeBytes;

   private const int StackByteThreshold = 256;
   private const int StackCharThreshold = 256;

   private readonly IAuditSubjectKeyStore _keyStore = keyStore ?? throw new ArgumentNullException(nameof(keyStore));

   /// <summary>Placeholder returned when a subject's encryption key has been shredded or verification fails.</summary>
   public string ErasedPlaceholder { get; } = erasedPlaceholder ?? "[ERASED]";

   /// <inheritdoc />
   public string? Protect(string? subjectId, string propertyName, string? plaintext)
   {
      if (plaintext is null)
      {
         return null;
      }

      ArgumentException.ThrowIfNullOrWhiteSpace(propertyName);

      var effectiveSubject = string.IsNullOrWhiteSpace(subjectId) ? DefaultSubjectId : subjectId;
      var key = _keyStore.GetOrCreateKey(effectiveSubject);
      var plainByteCount = Encoding.UTF8.GetByteCount(plaintext);
      var packetLength = HeaderSizeBytes + plainByteCount;

      Span<byte> plainStack = stackalloc byte[StackByteThreshold];
      using var plainOwner = plainByteCount <= plainStack.Length
         ? new SpanOwner<byte>(plainStack[..plainByteCount])
         : new SpanOwner<byte>(plainByteCount, clearArray: false);

      Span<byte> packetStack = stackalloc byte[StackByteThreshold];
      using var packetOwner = packetLength <= packetStack.Length
         ? new SpanOwner<byte>(packetStack[..packetLength])
         : new SpanOwner<byte>(packetLength, clearArray: false);

      var aadLength = GetAadByteCount(effectiveSubject.AsSpan(), propertyName.AsSpan());
      Span<byte> aadStack = stackalloc byte[StackByteThreshold];
      using var aadOwner = aadLength <= aadStack.Length
         ? new SpanOwner<byte>(aadStack[..aadLength])
         : new SpanOwner<byte>(aadLength, clearArray: false);

      var plainBytes = plainOwner.Span;
      var packet = packetOwner.Span;
      var aad = aadOwner.Span;

      try
      {
         var plainWritten = Encoding.UTF8.GetBytes(plaintext.AsSpan(), plainBytes);
         var aadWritten = WriteAadBytes(effectiveSubject.AsSpan(), propertyName.AsSpan(), aad);

         var nonce = packet[..NonceSizeBytes];
         var tag = packet.Slice(NonceSizeBytes, TagSizeBytes);
         var cipher = packet.Slice(HeaderSizeBytes, plainWritten);

         RandomNumberGenerator.Fill(nonce);

         using var aes = new AesGcm(key, TagSizeBytes);
         aes.Encrypt(nonce, plainBytes[..plainWritten], cipher, tag, aad[..aadWritten]);

         return FormatEnvelope(effectiveSubject, packet[..(HeaderSizeBytes + plainWritten)]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plainBytes);
      }
   }

   /// <inheritdoc />
   public string? Unprotect(string propertyName, string? protectedValue)
   {
      if (protectedValue is null)
      {
         return null;
      }

      ArgumentException.ThrowIfNullOrWhiteSpace(propertyName);

      var valueSpan = protectedValue.AsSpan();

      if (!valueSpan.StartsWith(Prefix.AsSpan(), StringComparison.Ordinal))
      {
         return protectedValue;
      }

      var separatorIndex = valueSpan.LastIndexOf(':');

      if (separatorIndex <= Prefix.Length)
      {
         return ErasedPlaceholder;
      }

      var subjectSpan = valueSpan[Prefix.Length..separatorIndex];
      var base64Span = valueSpan[(separatorIndex + 1)..];

      if (subjectSpan.IsEmpty || base64Span.IsEmpty)
      {
         return ErasedPlaceholder;
      }

      var subjectId = subjectSpan.ToString();
      var key = _keyStore.TryGetKey(subjectId);

      if (key is null)
      {
         return ErasedPlaceholder;
      }

      var maxDecodedBytesLong = (((long)base64Span.Length + 3L) / 4L) * 3L;

      if (maxDecodedBytesLong > int.MaxValue)
      {
         return ErasedPlaceholder;
      }

      var maxDecodedBytes = (int)maxDecodedBytesLong;
      Span<byte> packetStack = stackalloc byte[StackByteThreshold];
      using var packetOwner = maxDecodedBytes <= packetStack.Length
         ? new SpanOwner<byte>(packetStack[..maxDecodedBytes])
         : new SpanOwner<byte>(maxDecodedBytes, clearArray: false);

      if (!Convert.TryFromBase64Chars(base64Span, packetOwner.Span, out var packetLength)
         || packetLength < HeaderSizeBytes)
      {
         return ErasedPlaceholder;
      }

      var packet = packetOwner.Span[..packetLength];
      var cipherLength = packetLength - HeaderSizeBytes;

      Span<byte> plainStack = stackalloc byte[StackByteThreshold];
      using var plainOwner = cipherLength <= plainStack.Length
         ? new SpanOwner<byte>(plainStack[..cipherLength])
         : new SpanOwner<byte>(cipherLength, clearArray: false);

      var aadLength = GetAadByteCount(subjectSpan, propertyName.AsSpan());
      Span<byte> aadStack = stackalloc byte[StackByteThreshold];
      using var aadOwner = aadLength <= aadStack.Length
         ? new SpanOwner<byte>(aadStack[..aadLength])
         : new SpanOwner<byte>(aadLength, clearArray: false);

      var plainBytes = plainOwner.Span;
      var aad = aadOwner.Span;

      try
      {
         var aadWritten = WriteAadBytes(subjectSpan, propertyName.AsSpan(), aad);
         var nonce = packet[..NonceSizeBytes];
         var tag = packet.Slice(NonceSizeBytes, TagSizeBytes);
         var cipher = packet[HeaderSizeBytes..];

         using var aes = new AesGcm(key, TagSizeBytes);
         aes.Decrypt(nonce, cipher, tag, plainBytes, aad[..aadWritten]);

         return Encoding.UTF8.GetString(plainBytes);
      }
      catch (CryptographicException)
      {
         return ErasedPlaceholder;
      }
      catch (ArgumentException)
      {
         return ErasedPlaceholder;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(plainBytes);
      }
   }

   private static int GetAadByteCount(ReadOnlySpan<char> subject, ReadOnlySpan<char> propertyName)
      => 4 + Encoding.UTF8.GetByteCount(subject) + 1 + Encoding.UTF8.GetMaxByteCount(propertyName.Length);

   private static int WriteAadBytes(
      ReadOnlySpan<char> subject,
      ReadOnlySpan<char> propertyName,
      Span<byte> destination)
   {
      var subjectBytes = Encoding.UTF8.GetBytes(subject, destination[4..]);
      BinaryPrimitives.WriteInt32BigEndian(destination, subjectBytes);

      var written = 4 + subjectBytes;
      destination[written++] = (byte)'|';

      Span<char> lowerStack = stackalloc char[StackCharThreshold];
      using var lowerOwner = propertyName.Length <= lowerStack.Length
         ? new SpanOwner<char>(lowerStack[..propertyName.Length])
         : new SpanOwner<char>(propertyName.Length, clearArray: false);

      var lowerSpan = lowerOwner.Span;

      for (var i = 0; i < propertyName.Length; i++)
      {
         lowerSpan[i] = char.ToLowerInvariant(propertyName[i]);
      }

      written += Encoding.UTF8.GetBytes(lowerSpan, destination[written..]);
      return written;
   }

   private static string FormatEnvelope(string subjectId, ReadOnlySpan<byte> packet)
   {
      var base64Length = ((packet.Length + 2) / 3) * 4;
      var totalChars = Prefix.Length + subjectId.Length + 1 + base64Length;

      Span<char> charStack = stackalloc char[StackCharThreshold];
      using var charOwner = totalChars <= charStack.Length
         ? new SpanOwner<char>(charStack[..totalChars])
         : new SpanOwner<char>(totalChars, clearArray: false);

      var destination = charOwner.Span;
      var offset = 0;

      Prefix.AsSpan().CopyTo(destination[offset..]);
      offset += Prefix.Length;

      subjectId.AsSpan().CopyTo(destination[offset..]);
      offset += subjectId.Length;

      destination[offset++] = ':';

      Convert.TryToBase64Chars(packet, destination[offset..], out var base64Written);
      return new string(destination[..(offset + base64Written)]);
   }
}
