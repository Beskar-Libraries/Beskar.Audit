using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Memory.Owners;

namespace Beskar.Audit.Integrity;

/// <summary>
/// Keyed HMAC-SHA256 checkpoint signer for symmetric KMS-backed chain anchoring.
/// </summary>
public sealed class HmacAuditCheckpointSigner : IAuditCheckpointSigner, IDisposable
{
   private const int KeySizeBytes = 32;
   private const int TagSizeBytes = 32;
   private const int StackByteThreshold = 256;
   private const string KeyDomainPrefix = "beskar.audit.ckpt.key.v1|";

   private readonly byte[] _key;
   private readonly Lock _keyLock = new();
   private bool _disposed;

   /// <inheritdoc />
   public string KeyId { get; }

   /// <inheritdoc />
   public AuditCheckpointAlgorithm Algorithm => AuditCheckpointAlgorithm.HmacSha256;

   /// <summary>Creates a signer using a domain-separated 32-byte key derived from <paramref name="secret"/>.</summary>
   public HmacAuditCheckpointSigner(string secret, string keyId = "hmac-v1")
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(secret);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      KeyId = keyId;

      var totalLength = Encoding.UTF8.GetByteCount(KeyDomainPrefix) + Encoding.UTF8.GetByteCount(secret);
      Span<byte> stackBuffer = stackalloc byte[StackByteThreshold];
      using var owner = totalLength <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..totalLength])
         : new SpanOwner<byte>(totalLength, clearArray: false);

      var span = owner.Span;

      try
      {
         var written = Encoding.UTF8.GetBytes(KeyDomainPrefix.AsSpan(), span);
         written += Encoding.UTF8.GetBytes(secret.AsSpan(), span[written..]);

         _key = new byte[KeySizeBytes];
         SHA256.HashData(span[..written], _key);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(span);
      }
   }

   /// <summary>Creates a signer backed by a caller-provided raw key of at least 32 bytes.</summary>
   public HmacAuditCheckpointSigner(ReadOnlySpan<byte> key, string keyId = "hmac-v1")
   {
      if (key.Length < KeySizeBytes)
      {
         throw new ArgumentException($"Key must be at least {KeySizeBytes} bytes.", nameof(key));
      }

      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      KeyId = keyId;
      _key = key.ToArray();
   }

   /// <inheritdoc />
   public byte[] Sign(ReadOnlySpan<byte> payload)
   {
      using (_keyLock.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         var mac = new byte[TagSizeBytes];
         HMACSHA256.HashData(_key, payload, mac);

         return mac;
      }
   }

   /// <inheritdoc />
   public bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature)
   {
      if (signature.Length != TagSizeBytes)
      {
         return false;
      }

      Span<byte> expected = stackalloc byte[TagSizeBytes];

      using (_keyLock.EnterScope())
      {
         if (_disposed)
         {
            return false;
         }

         HMACSHA256.HashData(_key, payload, expected);
      }

      var valid = CryptographicOperations.FixedTimeEquals(expected, signature);
      CryptographicOperations.ZeroMemory(expected);
      return valid;
   }

   /// <inheritdoc />
   public void Dispose()
   {
      using (_keyLock.EnterScope())
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;
         CryptographicOperations.ZeroMemory(_key);
      }
   }
}
