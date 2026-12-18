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
   private const int MaxCacheEntries = 4096;

   /// <summary>Default in-memory DEK cache lifetime before revalidating shredding status against the database.</summary>
   public static readonly TimeSpan DefaultCacheTtl = TimeSpan.FromMinutes(1);

   private readonly Func<IDbContextFactory<TContext>> _factoryProvider;
   private readonly TimeProvider _timeProvider;
   private readonly TimeSpan _cacheTtl;
   private readonly byte[]? _masterKek;
   private readonly Dictionary<string, EfCoreCachedSubjectKey> _cache = new(StringComparer.Ordinal);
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
      TimeProvider? timeProvider = null,
      TimeSpan? cacheTtl = null)
      : this(
         () => dbFactory ?? throw new ArgumentNullException(nameof(dbFactory)),
         masterKek32,
         timeProvider,
         cacheTtl)
   {
      ArgumentNullException.ThrowIfNull(dbFactory);
      _resolvedFactory = dbFactory;
   }

   internal EfCoreAuditSubjectKeyStore(
      Func<IDbContextFactory<TContext>> dbFactoryProvider,
      ReadOnlySpan<byte> masterKek32 = default,
      TimeProvider? timeProvider = null,
      TimeSpan? cacheTtl = null)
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

      if (cacheTtl.HasValue && cacheTtl.Value < TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(cacheTtl), "Cache TTL cannot be negative.");
      }

      _factoryProvider = dbFactoryProvider;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _cacheTtl = cacheTtl ?? DefaultCacheTtl;
   }

   /// <inheritdoc />
   public byte[] GetOrCreateKey(string subjectId)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentException.ThrowIfNullOrWhiteSpace(subjectId);

      using (_lock.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         var now = _timeProvider.GetUtcNow();

         if (TryGetCachedKeyLocked(subjectId, now, out var cachedCopy))
         {
            return cachedCopy;
         }

         using var db = CreateDbContext();

         var existing = db.Set<AuditSubjectKeyEntity>()
            .AsNoTracking()
            .FirstOrDefault(k => k.SubjectId == subjectId);

         if (existing is not null)
         {
            return UnwrapAndCacheExistingLocked(subjectId, existing, now);
         }

         var dek = RandomNumberGenerator.GetBytes(KeySizeBytes);
         var stored = WrapKey(subjectId, dek);

         db.Set<AuditSubjectKeyEntity>().Add(new AuditSubjectKeyEntity
         {
            SubjectId = subjectId,
            KeyBytes = stored,
            CreatedAtUtcTicks = now.UtcTicks
         });

         try
         {
            db.SaveChanges();

            return CacheAndCloneLocked(subjectId, dek, now);
         }
         catch (DbUpdateException ex)
         {
            CryptographicOperations.ZeroMemory(dek);

            using var retryDb = CreateDbContext();

            var racingEntity = retryDb.Set<AuditSubjectKeyEntity>()
               .AsNoTracking()
               .FirstOrDefault(k => k.SubjectId == subjectId)
               ?? throw new InvalidOperationException($"Failed to persist or reload key for subject '{subjectId}'.", ex);

            return UnwrapAndCacheExistingLocked(subjectId, racingEntity, now);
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

      using (_lock.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         var now = _timeProvider.GetUtcNow();

         if (TryGetCachedKeyLocked(subjectId, now, out var cachedCopy))
         {
            return cachedCopy;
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

         return CacheAndCloneLocked(subjectId, unwrapped, now);
      }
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

         if (_cache.Remove(subjectId, out var cached))
         {
            CryptographicOperations.ZeroMemory(cached.Key);
         }

         var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

         using var db = CreateDbContext();

         var entity = db.Set<AuditSubjectKeyEntity>()
            .FirstOrDefault(k => k.SubjectId == subjectId);

         if (entity is null)
         {
            db.Set<AuditSubjectKeyEntity>().Add(new AuditSubjectKeyEntity
            {
               SubjectId = subjectId,
               KeyBytes = null,
               CreatedAtUtcTicks = nowTicks,
               ShreddedAtUtcTicks = nowTicks
            });

            try
            {
               db.SaveChanges();
               return false;
            }
            catch (DbUpdateException)
            {
               return ShredExistingAfterRace(subjectId, nowTicks);
            }
         }

         if (entity.ShreddedAtUtcTicks.HasValue)
         {
            return false;
         }

         if (entity.KeyBytes is not null)
         {
            CryptographicOperations.ZeroMemory(entity.KeyBytes);
         }

         entity.KeyBytes = null;
         entity.ShreddedAtUtcTicks = nowTicks;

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

         foreach (var entry in _cache.Values)
         {
            CryptographicOperations.ZeroMemory(entry.Key);
         }

         _cache.Clear();

         if (_masterKek is not null)
         {
            CryptographicOperations.ZeroMemory(_masterKek);
         }
      }
   }

   private bool ShredExistingAfterRace(string subjectId, long nowTicks)
   {
      using var retryDb = CreateDbContext();

      var racingEntity = retryDb.Set<AuditSubjectKeyEntity>()
         .FirstOrDefault(k => k.SubjectId == subjectId);

      if (racingEntity is null || racingEntity.ShreddedAtUtcTicks.HasValue)
      {
         return false;
      }

      if (racingEntity.KeyBytes is not null)
      {
         CryptographicOperations.ZeroMemory(racingEntity.KeyBytes);
      }

      racingEntity.KeyBytes = null;
      racingEntity.ShreddedAtUtcTicks = nowTicks;

      retryDb.SaveChanges();

      return true;
   }

   private TContext CreateDbContext()
   {
      var factory = _resolvedFactory ??= _factoryProvider();
      return factory.CreateDbContext();
   }

   private bool TryGetCachedKeyLocked(string subjectId, DateTimeOffset now, out byte[] copy)
   {
      if (_cache.TryGetValue(subjectId, out var entry))
      {
         if (now < entry.ExpiresAtUtc)
         {
            copy = [.. entry.Key];
            return true;
         }

         _cache.Remove(subjectId);
         CryptographicOperations.ZeroMemory(entry.Key);
      }

      copy = [];
      return false;
   }

   private byte[] CacheAndCloneLocked(string subjectId, byte[] dek, DateTimeOffset now)
   {
      if (_cacheTtl <= TimeSpan.Zero)
      {
         return dek;
      }

      if (_cache.Remove(subjectId, out var existing))
      {
         CryptographicOperations.ZeroMemory(existing.Key);
      }

      if (_cache.Count >= MaxCacheEntries)
      {
         PruneCacheLocked(now);
      }

      var expiresAtUtc = now.UtcTicks > DateTimeOffset.MaxValue.UtcTicks - _cacheTtl.Ticks
         ? DateTimeOffset.MaxValue
         : now + _cacheTtl;

      _cache[subjectId] = new EfCoreCachedSubjectKey(dek, expiresAtUtc);

      return [.. dek];
   }

   private void PruneCacheLocked(DateTimeOffset now)
   {
      List<string>? expiredKeys = null;

      foreach (var pair in _cache)
      {
         if (now >= pair.Value.ExpiresAtUtc)
         {
            expiredKeys ??= [];
            expiredKeys.Add(pair.Key);
         }
      }

      if (expiredKeys is not null)
      {
         for (var i = 0; i < expiredKeys.Count; i++)
         {
            if (_cache.Remove(expiredKeys[i], out var expired))
            {
               CryptographicOperations.ZeroMemory(expired.Key);
            }
         }
      }

      if (_cache.Count >= MaxCacheEntries)
      {
         foreach (var entry in _cache.Values)
         {
            CryptographicOperations.ZeroMemory(entry.Key);
         }

         _cache.Clear();
      }
   }

   private byte[] UnwrapAndCacheExistingLocked(string subjectId, AuditSubjectKeyEntity entity, DateTimeOffset now)
   {
      if (entity.ShreddedAtUtcTicks.HasValue || entity.KeyBytes is null)
      {
         throw new InvalidOperationException($"Subject '{subjectId}' has already been crypto-shredded.");
      }

      var unwrapped = UnwrapKey(subjectId, entity.KeyBytes);

      return CacheAndCloneLocked(subjectId, unwrapped, now);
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
         if (stored.Length != KeySizeBytes)
         {
            throw new CryptographicException($"Stored key payload for subject '{subjectId}' has invalid length.");
         }

         return stored.ToArray();
      }

      if (stored.Length != HeaderSizeBytes + KeySizeBytes)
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
