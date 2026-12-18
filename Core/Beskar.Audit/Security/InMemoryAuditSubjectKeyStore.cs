using System.Collections.Concurrent;
using System.Security.Cryptography;
using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Security;

/// <summary>
/// Thread-safe in-memory per-subject 256-bit key store supporting deterministic GDPR crypto-shredding.
/// </summary>
public sealed class InMemoryAuditSubjectKeyStore : IAuditSubjectKeyStore, IDisposable
{
   private const int KeySizeBytes = 32;

   private readonly ConcurrentDictionary<string, byte[]> _keys = new(StringComparer.Ordinal);
   private readonly ConcurrentDictionary<string, byte> _shredded = new(StringComparer.Ordinal);
   private int _disposed;

   /// <inheritdoc />
   public byte[] GetOrCreateKey(string subjectId)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      ArgumentException.ThrowIfNullOrWhiteSpace(subjectId);

      if (_shredded.ContainsKey(subjectId))
      {
         throw new InvalidOperationException($"Subject '{subjectId}' has already been crypto-shredded.");
      }

      return _keys.GetOrAdd(subjectId, static _ => RandomNumberGenerator.GetBytes(KeySizeBytes));
   }

   /// <inheritdoc />
   public byte[]? TryGetKey(string subjectId)
   {
      if (Volatile.Read(ref _disposed) != 0 || string.IsNullOrWhiteSpace(subjectId))
      {
         return null;
      }

      return _keys.GetValueOrDefault(subjectId);
   }

   /// <inheritdoc />
   public bool ShredSubject(string subjectId)
   {
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return false;
      }

      if (_keys.TryRemove(subjectId, out var key))
      {
         _shredded[subjectId] = 1;
         CryptographicOperations.ZeroMemory(key);
         return true;
      }

      return false;
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      foreach (var entry in _keys)
      {
         if (_keys.TryRemove(entry.Key, out var key))
         {
            CryptographicOperations.ZeroMemory(key);
         }
      }

      _shredded.Clear();
   }
}
