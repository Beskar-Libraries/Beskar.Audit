using System.Security.Cryptography;
using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Security;

/// <summary>
/// Thread-safe in-memory per-subject 256-bit key store supporting deterministic GDPR crypto-shredding.
/// </summary>
public sealed class InMemoryAuditSubjectKeyStore : IAuditSubjectKeyStore, IDisposable
{
   private const int KeySizeBytes = 32;

   private readonly Lock _gate = new();
   private readonly Dictionary<string, byte[]> _keys = new(StringComparer.Ordinal);
   private readonly HashSet<string> _shredded = new(StringComparer.Ordinal);
   private bool _disposed;

   /// <inheritdoc />
   public byte[] GetOrCreateKey(string subjectId)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(subjectId);

      using (_gate.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         if (_shredded.Contains(subjectId))
         {
            throw new InvalidOperationException($"Subject '{subjectId}' has already been crypto-shredded.");
         }

         if (!_keys.TryGetValue(subjectId, out var key))
         {
            key = RandomNumberGenerator.GetBytes(KeySizeBytes);
            _keys[subjectId] = key;
         }

         return [.. key];
      }
   }

   /// <inheritdoc />
   public byte[]? TryGetKey(string subjectId)
   {
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return null;
      }

      using (_gate.EnterScope())
      {
         if (_disposed || _shredded.Contains(subjectId))
         {
            return null;
         }

         return _keys.TryGetValue(subjectId, out var key) ? [.. key] : null;
      }
   }

   /// <inheritdoc />
   public bool ShredSubject(string subjectId)
   {
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return false;
      }

      using (_gate.EnterScope())
      {
         if (_disposed)
         {
            return false;
         }

         _shredded.Add(subjectId);

         if (_keys.Remove(subjectId, out var key))
         {
            CryptographicOperations.ZeroMemory(key);
            return true;
         }

         return false;
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      using (_gate.EnterScope())
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;

         foreach (var key in _keys.Values)
         {
            CryptographicOperations.ZeroMemory(key);
         }

         _keys.Clear();
         _shredded.Clear();
      }
   }
}
