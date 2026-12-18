using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Memory.Owners;

namespace Beskar.Audit.Security;

/// <summary>
/// Default span-first redactor and keyed HMAC-SHA256 / SHA-256 sensitive-field hasher.
/// </summary>
public sealed class DefaultAuditRedactor : IAuditRedactor, IDisposable
{
   private const int StackByteThreshold = 256;

   private const string DefaultMask = "***";
   private const string HashPrefix = "sha256:";
   private const string KeyDomainPrefix = "beskar.audit.hash.v1|";

   /// <summary>Shared stateless redactor instance using unkeyed SHA-256 hashing.</summary>
   public static DefaultAuditRedactor Instance { get; } = new(isSharedInstance: true);

   private readonly byte[]? _hmacKey;
   private readonly bool _isSharedInstance;
   private readonly Lock _keyLock = new();

   private bool _disposed;

   /// <summary>Creates a redactor with unkeyed SHA-256 hashing.</summary>
   public DefaultAuditRedactor()
      : this(isSharedInstance: false)
   {
   }

   private DefaultAuditRedactor(bool isSharedInstance)
   {
      _isSharedInstance = isSharedInstance;
   }

   /// <summary>Creates a redactor using a domain-separated 32-byte HMAC-SHA256 key derived from <paramref name="hashSecret"/>.</summary>
   public DefaultAuditRedactor(string? hashSecret)
   {
      if (string.IsNullOrEmpty(hashSecret))
      {
         return;
      }

      var prefixByteCount = Encoding.UTF8.GetByteCount(KeyDomainPrefix);
      var secretByteCount = Encoding.UTF8.GetByteCount(hashSecret);
      var totalLength = prefixByteCount + secretByteCount;

      Span<byte> stackBuffer = stackalloc byte[StackByteThreshold];
      using var owner = totalLength <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..totalLength])
         : new SpanOwner<byte>(totalLength, clearArray: false);

      var span = owner.Span;

      try
      {
         var written = Encoding.UTF8.GetBytes(KeyDomainPrefix.AsSpan(), span);
         written += Encoding.UTF8.GetBytes(hashSecret.AsSpan(), span[written..]);

         _hmacKey = new byte[32];
         SHA256.HashData(span[..written], _hmacKey);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(span);
      }
   }

   /// <summary>Creates a redactor backed by a caller-provided raw HMAC-SHA256 key.</summary>
   public DefaultAuditRedactor(ReadOnlySpan<byte> hmacKey)
   {
      if (!hmacKey.IsEmpty)
      {
         _hmacKey = [.. hmacKey];
      }
   }

   /// <inheritdoc />
   public string? Redact(string? value, AuditRedactionMode mode, string mask)
   {
      if (value is null)
      {
         return null;
      }

      if (mode == AuditRedactionMode.Remove)
      {
         return null;
      }

      if (mode == AuditRedactionMode.Hash)
      {
         return Hash(value);
      }

      var effectiveMask = string.IsNullOrEmpty(mask) ? DefaultMask : mask;

      return mode switch
      {
         AuditRedactionMode.Full => effectiveMask,
         AuditRedactionMode.Email => RedactEmail(value, effectiveMask),
         AuditRedactionMode.Last4 => RedactLast4(value, effectiveMask),
         _ => effectiveMask
      };
   }

   /// <inheritdoc />
   public string? Hash(string? value)
   {
      if (value is null)
      {
         return null;
      }

      var byteCount = Encoding.UTF8.GetByteCount(value);

      Span<byte> stackBuffer = stackalloc byte[StackByteThreshold];
      using var owner = byteCount <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..byteCount])
         : new SpanOwner<byte>(byteCount, clearArray: false);

      var utf8 = owner.Span;
      Span<byte> digest = stackalloc byte[32];

      try
      {
         var written = Encoding.UTF8.GetBytes(value.AsSpan(), utf8);
         var payload = utf8[..written];

         if (_hmacKey is not null)
         {
            using (_keyLock.EnterScope())
            {
               ObjectDisposedException.ThrowIf(_disposed, this);
               HMACSHA256.HashData(_hmacKey, payload, digest);
            }
         }
         else
         {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
            SHA256.HashData(payload, digest);
         }

         return FormatSha256Digest(digest);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(utf8);
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (_isSharedInstance)
      {
         return;
      }

      using (_keyLock.EnterScope())
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;

         if (_hmacKey is not null)
         {
            CryptographicOperations.ZeroMemory(_hmacKey);
         }
      }
   }

   private static string RedactEmail(string email, string mask)
   {
      var span = email.AsSpan();
      var atIndex = span.LastIndexOf('@');

      if (atIndex <= 0 || atIndex == span.Length - 1)
      {
         return mask;
      }

      return string.Concat(span[..1], mask.AsSpan(), span[atIndex..]);
   }

   private static string RedactLast4(string value, string mask)
   {
      var span = value.AsSpan();

      if (span.Length <= 4)
      {
         return mask;
      }

      return string.Concat(mask.AsSpan(), span[^4..]);
   }

   private static string FormatSha256Digest(ReadOnlySpan<byte> digest)
   {
      Span<char> chars = stackalloc char[HashPrefix.Length + 64];
      HashPrefix.AsSpan().CopyTo(chars);
      Convert.TryToHexStringLower(digest, chars[HashPrefix.Length..], out _);

      return new string(chars);
   }
}
