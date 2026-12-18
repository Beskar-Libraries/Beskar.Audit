using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Memory.Owners;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Security;

/// <summary>
/// Durable database-backed <see cref="IAuditSubjectKeyStore"/> enabling GDPR crypto-shredding across pods.
/// Optionally wraps per-subject Data Encryption Keys (DEKs) at rest using an AES-256-GCM Master KEK.
/// </summary>
public sealed class EfCoreAuditSubjectKeyStore<TContext> : IAuditSubjectKeyStore, IDisposable
   where TContext : DbContext
{
   private const int KeySizeBytes = 32;
   private const int NonceSizeBytes = 12;
   private const int TagSizeBytes = 16;
   private const int HeaderSizeBytes = NonceSizeBytes + TagSizeBytes;
   private const int StackAadThreshold = 256;

   private readonly Func<IDbContextFactory<TContext>> _factoryProvider;
   private readonly TimeProvider _timeProvider;
   private readonly byte[]? _masterKek;
   private readonly ConcurrentDictionary<string, byte[]> _cache = new(StringComparer.Ordinal);
   private readonly Lock _lock = new();

   private IDbContextFactory<TContext>? _resolvedFactory;
   private bool _disposed;

   /// <summary>
   /// Creates a durable key store backed by <paramref name="dbFactory"/>, optionally wrapping stored DEKs
   /// using a 32-byte AES-256-GCM <paramref name="masterKek32"/>.
   /// </summary>
   public EfCoreAuditSubjectKeyStore(
      IDbContextFactory<TContext> dbFactory,
      ReadOnlySpan<byte> masterKek32 = default,
      TimeProvider? timeProvider = null)
      : this(
         () => dbFactory ?? throw new ArgumentNullException(nameof(dbFactory)),
         masterKek32,
         timeProvider)
   {
      ArgumentNullException.ThrowIfNull(dbFactory);
      _resolvedFactory = dbFactory;
   }

   internal EfCoreAuditSubjectKeyStore(
      Func<IDbContextFactory<TContext>> dbFactoryProvider,
      ReadOnlySpan<byte> masterKek32 = default,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(dbFactoryProvider);

      if (!masterKek32.IsEmpty)
      {
         if (masterKek32.Length != KeySizeBytes)
         {
            throw new ArgumentException($"Master KEK must be exactly {KeySizeBytes} bytes.", nameof(masterKek32));
         }

         _masterKek = masterKek32.ToArray();
      }

      _factoryProvider = dbFactoryProvider;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public byte[] GetOrCreateKey(string subjectId)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentException.ThrowIfNullOrWhiteSpace(subjectId);

      if (_cache.TryGetValue(subjectId, out var cached))
      {
         return cached;
      }

      using (_lock.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         if (_cache.TryGetValue(subjectId, out cached))
         {
            return cached;
         }

         using var db = CreateDbContext();

         var existing = db.Set<AuditSubjectKeyEntity>()
            .AsNoTracking()
            .FirstOrDefault(k => k.SubjectId == subjectId);

         if (existing is not null)
         {
            return UnwrapAndCacheExisting(subjectId, existing);
         }

         var dek = RandomNumberGenerator.GetBytes(KeySizeBytes);
         var stored = WrapKey(subjectId, dek);

         db.Set<AuditSubjectKeyEntity>().Add(new AuditSubjectKeyEntity
         {
            SubjectId = subjectId,
            KeyBytes = stored,
            CreatedAtUtcTicks = _timeProvider.GetUtcNow().UtcTicks
         });

         try
         {
            db.SaveChanges();
            _cache[subjectId] = dek;

            return dek;
         }
         catch (DbUpdateException)
         {
            CryptographicOperations.ZeroMemory(dek);

            using var retryDb = CreateDbContext();

            var racingEntity = retryDb.Set<AuditSubjectKeyEntity>()
               .AsNoTracking()
               .FirstOrDefault(k => k.SubjectId == subjectId)
               ?? throw new InvalidOperationException($"Failed to persist or reload key for subject '{subjectId}'.");

            return UnwrapAndCacheExisting(subjectId, racingEntity);
         }
      }
   }

   /// <inheritdoc />
   public byte[]? TryGetKey(string subjectId)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return null;
      }

      if (_cache.TryGetValue(subjectId, out var cached))
      {
         return cached;
      }

      using var db = CreateDbContext();

      var existing = db.Set<AuditSubjectKeyEntity>()
         .AsNoTracking()
         .FirstOrDefault(k => k.SubjectId == subjectId);

      if (existing is null || existing.ShreddedAtUtcTicks.HasValue || existing.KeyBytes is null)
      {
         return null;
      }

      var unwrapped = UnwrapKey(subjectId, existing.KeyBytes);
      _cache[subjectId] = unwrapped;

      return unwrapped;
   }

   /// <inheritdoc />
   public bool ShredSubject(string subjectId)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return false;
      }

      using (_lock.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         if (_cache.TryRemove(subjectId, out var cached))
         {
            CryptographicOperations.ZeroMemory(cached);
         }

         using var db = CreateDbContext();

         var entity = db.Set<AuditSubjectKeyEntity>()
            .FirstOrDefault(k => k.SubjectId == subjectId);

         if (entity is null || entity.ShreddedAtUtcTicks.HasValue)
         {
            return false;
         }

         if (entity.KeyBytes is not null)
         {
            CryptographicOperations.ZeroMemory(entity.KeyBytes);
         }

         entity.KeyBytes = null;
         entity.ShreddedAtUtcTicks = _timeProvider.GetUtcNow().UtcTicks;

         db.SaveChanges();

         return true;
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      using (_lock.EnterScope())
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;

         foreach (var key in _cache.Values)
         {
            CryptographicOperations.ZeroMemory(key);
         }

         _cache.Clear();

         if (_masterKek is not null)
         {
            CryptographicOperations.ZeroMemory(_masterKek);
         }
      }
   }

   private TContext CreateDbContext()
   {
      var factory = _resolvedFactory ??= _factoryProvider();
      return factory.CreateDbContext();
   }

   private byte[] UnwrapAndCacheExisting(string subjectId, AuditSubjectKeyEntity entity)
   {
      if (entity.ShreddedAtUtcTicks.HasValue || entity.KeyBytes is null)
      {
         throw new InvalidOperationException($"Subject '{subjectId}' has already been crypto-shredded.");
      }

      var unwrapped = UnwrapKey(subjectId, entity.KeyBytes);
      _cache[subjectId] = unwrapped;

      return unwrapped;
   }

   private byte[] WrapKey(string subjectId, ReadOnlySpan<byte> dek)
   {
      if (_masterKek is null)
      {
         return dek.ToArray();
      }

      var packet = new byte[HeaderSizeBytes + dek.Length];
      var nonce = packet.AsSpan(0, NonceSizeBytes);
      var tag = packet.AsSpan(NonceSizeBytes, TagSizeBytes);
      var cipher = packet.AsSpan(HeaderSizeBytes, dek.Length);

      RandomNumberGenerator.Fill(nonce);

      var aadByteCount = Encoding.UTF8.GetByteCount(subjectId);
      Span<byte> aadStack = stackalloc byte[StackAadThreshold];

      using var aadOwner = aadByteCount <= aadStack.Length
         ? new SpanOwner<byte>(aadStack[..aadByteCount])
         : new SpanOwner<byte>(aadByteCount, clearArray: false);

      var aadWritten = Encoding.UTF8.GetBytes(subjectId.AsSpan(), aadOwner.Span);

      using var aes = new AesGcm(_masterKek, TagSizeBytes);
      aes.Encrypt(nonce, dek, cipher, tag, aadOwner.Span[..aadWritten]);

      return packet;
   }

   private byte[] UnwrapKey(string subjectId, ReadOnlySpan<byte> stored)
   {
      if (_masterKek is null)
      {
         return stored.ToArray();
      }

      if (stored.Length <= HeaderSizeBytes)
      {
         throw new CryptographicException($"Stored key payload for subject '{subjectId}' is truncated or corrupted.");
      }

      var nonce = stored[..NonceSizeBytes];
      var tag = stored.Slice(NonceSizeBytes, TagSizeBytes);
      var cipher = stored[HeaderSizeBytes..];
      var dek = new byte[cipher.Length];

      var aadByteCount = Encoding.UTF8.GetByteCount(subjectId);
      Span<byte> aadStack = stackalloc byte[StackAadThreshold];

      using var aadOwner = aadByteCount <= aadStack.Length
         ? new SpanOwner<byte>(aadStack[..aadByteCount])
         : new SpanOwner<byte>(aadByteCount, clearArray: false);

      var aadWritten = Encoding.UTF8.GetBytes(subjectId.AsSpan(), aadOwner.Span);

      try
      {
         using var aes = new AesGcm(_masterKek, TagSizeBytes);
         aes.Decrypt(nonce, cipher, tag, dek, aadOwner.Span[..aadWritten]);

         return dek;
      }
      catch
      {
         CryptographicOperations.ZeroMemory(dek);
         throw;
      }
   }
}
