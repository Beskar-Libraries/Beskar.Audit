using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Sinks.Internal;
using Beskar.Memory.Owners;

namespace Beskar.Audit.Sinks.Files;

/// <summary>
/// High-throughput, NativeAOT-safe append-only NDJSON file audit sink with size-based file rotation,
/// multi-file <see cref="IAuditReader"/> querying, crash-safe retention purging, and hash-chain verification.
/// </summary>
public sealed class FileAuditSink
   : IAuditFlushableSink, IAuditReader, IAuditPurgeable, IAsyncDisposable, IDisposable
{
   private const int StackReadByteThreshold = 512;
   private const int MaxRetainedWriteBufferCapacity = 64 * 1024;

   private readonly FileAuditSinkOptions _options;
   private readonly IAuditHasher _hasher;
   private readonly string _normalizedDirectoryPrefix;
   private readonly SemaphoreSlim _ioGate = new(1, 1);

   private ArrayBufferWriter<byte> _writeBuffer = new(512);
   private FileStream? _stream;

   private string? _currentFilePath;
   private int _segmentCounter;
   private int _disposed;

   /// <summary>Creates a rolling NDJSON file audit sink configured with <paramref name="options"/>.</summary>
   public FileAuditSink(FileAuditSinkOptions options, IAuditHasher? hasher = null)
   {
      _options = options ?? throw new ArgumentNullException(nameof(options));
      _hasher = hasher ?? DefaultAuditHasher.Instance;

      if (string.IsNullOrWhiteSpace(options.DirectoryPath))
      {
         throw new ArgumentException("DirectoryPath must not be empty.", nameof(options));
      }

      ValidateFilePrefix(options.FilePrefix);

      var fullDir = Path.GetFullPath(_options.DirectoryPath);
      _normalizedDirectoryPrefix = Path.TrimEndingDirectorySeparator(fullDir) + Path.DirectorySeparatorChar;

      Directory.CreateDirectory(fullDir);
   }

   /// <summary>Creates a rolling NDJSON file audit sink targeting <paramref name="directoryPath"/>.</summary>
   public FileAuditSink(
      string directoryPath,
      string filePrefix = "audit",
      long maxFileSizeBytes = 32 * 1024 * 1024,
      IAuditHasher? hasher = null)
      : this(
         new FileAuditSinkOptions
         {
            DirectoryPath = directoryPath,
            FilePrefix = filePrefix,
            MaxFileSizeBytes = maxFileSizeBytes
         },
         hasher)
   {
   }

   /// <inheritdoc />
   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(record);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      await _ioGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

         ResetWriteBuffer();
         AuditNdjsonCodec.WriteLine(_writeBuffer, record);

         EnsureStream(_writeBuffer.WrittenCount);
         await _stream!.WriteAsync(_writeBuffer.WrittenMemory, ct).ConfigureAwait(false);

         if (_options.FlushImmediately)
         {
            await _stream.FlushAsync(ct).ConfigureAwait(false);
         }
      }
      finally
      {
         _ioGate.Release();
      }
   }

   /// <inheritdoc />
   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (records.Count == 0)
      {
         return;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      await _ioGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

         for (var i = 0; i < records.Count; i++)
         {
            ResetWriteBuffer();
            AuditNdjsonCodec.WriteLine(_writeBuffer, records[i]);

            EnsureStream(_writeBuffer.WrittenCount);
            await _stream!.WriteAsync(_writeBuffer.WrittenMemory, ct).ConfigureAwait(false);
         }

         if (_options.FlushImmediately && _stream is not null)
         {
            await _stream.FlushAsync(ct).ConfigureAwait(false);
         }
      }
      finally
      {
         _ioGate.Release();
      }
   }

   /// <inheritdoc />
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      await _ioGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         if (_stream is not null)
         {
            await _stream.FlushAsync(ct).ConfigureAwait(false);
         }
      }
      finally
      {
         _ioGate.Release();
      }
   }

   /// <summary>Returns all NDJSON segment file paths ordered chronologically by filename.</summary>
   public IReadOnlyList<string> GetLogFiles()
   {
      if (!Directory.Exists(_options.DirectoryPath))
      {
         return [];
      }

      var files = Directory.GetFiles(_options.DirectoryPath, $"{_options.FilePrefix}-*.ndjson");
      Array.Sort(files, StringComparer.Ordinal);
      return files;
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditRecord> QueryAsync(
      AuditQuery query,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      var matched = await ReadAllMatchingAsync(query, ct).ConfigureAwait(false);

      matched.Sort(query.SortDirection == AuditSortDirection.Ascending
         ? AuditQueryMatcher.CompareAscending
         : AuditQueryMatcher.CompareDescending);

      var limit = query.Limit <= 0 ? int.MaxValue : query.Limit;
      var start = query.Cursor.HasValue ? 0 : Math.Max(0, query.Offset);
      var end = start >= matched.Count ? start : start + Math.Min(matched.Count - start, limit);

      for (var i = start; i < end; i++)
      {
         ct.ThrowIfCancellationRequested();
         yield return matched[i];
      }
   }

   /// <inheritdoc />
   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
      => AuditSinkPaging.QueryPageAsync(this, query, ct);

   /// <inheritdoc />
   public async ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      var matched = await ReadAllMatchingAsync(query, ct).ConfigureAwait(false);
      return matched.Count;
   }

   /// <inheritdoc />
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(
      AuditScopeKey scope,
      CancellationToken ct = default)
      => AuditSinkChainVerifier.VerifyScopeAsync(this, scope, _hasher, ct);

   /// <inheritdoc />
   public async ValueTask<long> PurgeExpiredAsync(
      AuditRetentionPolicy policy,
      DateTimeOffset? nowUtc = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(policy);

      var now = nowUtc ?? DateTimeOffset.UtcNow;
      long removed = 0;

      await _ioGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         await CloseActiveStreamAsync(ct).ConfigureAwait(false);

         var files = GetLogFiles();
         var lineBuffer = new ArrayBufferWriter<byte>(512);

         for (var i = 0; i < files.Count; i++)
         {
            var filePath = files[i];
            var kept = new List<AuditRecord>();
            var fileRemoved = 0;

            await using (var input = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var reader = new StreamReader(input, Encoding.UTF8))
            {
               while (await reader.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
               {
                  if (string.IsNullOrWhiteSpace(line))
                  {
                     continue;
                  }

                  if (TryParseLine(line, out var record) && record is not null)
                  {
                     if (policy.IsExpired(record, now))
                     {
                        fileRemoved++;
                        continue;
                     }

                     kept.Add(record);
                  }
               }
            }

            if (fileRemoved == 0)
            {
               continue;
            }

            removed += fileRemoved;

            if (kept.Count == 0)
            {
               File.Delete(filePath);
            }
            else
            {
               var tempPath = filePath + ".tmp";

               await using (var output = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 16384, useAsync: true))
               {
                  for (var k = 0; k < kept.Count; k++)
                  {
                     lineBuffer.ResetWrittenCount();
                     AuditNdjsonCodec.WriteLine(lineBuffer, kept[k]);
                     await output.WriteAsync(lineBuffer.WrittenMemory, ct).ConfigureAwait(false);
                  }

                  await output.FlushAsync(ct).ConfigureAwait(false);
                  output.Flush(flushToDisk: true);
               }

               File.Move(tempPath, filePath, overwrite: true);
            }
         }
      }
      finally
      {
         _ioGate.Release();
      }

      return removed;
   }

   /// <summary>Deletes specific segment files safely under the file sink I/O gate (used for WAL replay cleanup).</summary>
   public async ValueTask DeleteFilesAsync(IReadOnlyList<string> filesToDelete, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(filesToDelete);

      if (filesToDelete.Count == 0)
      {
         return;
      }

      var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
      var validatedPaths = new string[filesToDelete.Count];

      for (var i = 0; i < filesToDelete.Count; i++)
      {
         var rawPath = filesToDelete[i];

         if (string.IsNullOrWhiteSpace(rawPath))
         {
            throw new ArgumentException("File path must not be null or whitespace.", nameof(filesToDelete));
         }

         var fullPath = Path.GetFullPath(rawPath);

         if (!fullPath.StartsWith(_normalizedDirectoryPrefix, comparison))
         {
            throw new ArgumentException($"Path '{rawPath}' is outside the audit sink directory.", nameof(filesToDelete));
         }

         validatedPaths[i] = fullPath;
      }

      await _ioGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         if (_currentFilePath is not null)
         {
            var currentFull = Path.GetFullPath(_currentFilePath);

            for (var i = 0; i < validatedPaths.Length; i++)
            {
               if (string.Equals(validatedPaths[i], currentFull, comparison))
               {
                  await CloseActiveStreamAsync(ct).ConfigureAwait(false);
                  break;
               }
            }
         }

         for (var i = 0; i < validatedPaths.Length; i++)
         {
            if (File.Exists(validatedPaths[i]))
            {
               File.Delete(validatedPaths[i]);
            }
         }
      }
      finally
      {
         _ioGate.Release();
      }
   }

   internal async ValueTask<IReadOnlyList<string>> RotateAndSnapshotClosedSegmentsAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      await _ioGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
         await CloseActiveStreamAsync(ct).ConfigureAwait(false);
         return GetLogFiles();
      }
      finally
      {
         _ioGate.Release();
      }
   }

   internal static async Task<List<AuditRecord>> ReadFilesAsync(IReadOnlyList<string> filePaths, CancellationToken ct = default)
   {
      var results = new List<AuditRecord>();

      for (var i = 0; i < filePaths.Count; i++)
      {
         var path = filePaths[i];

         if (!File.Exists(path))
         {
            continue;
         }

         await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
         using var reader = new StreamReader(stream, Encoding.UTF8);

         while (await reader.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
         {
            if (string.IsNullOrWhiteSpace(line))
            {
               continue;
            }

            if (TryParseLine(line, out var record) && record is not null)
            {
               results.Add(record);
            }
         }
      }

      return results;
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      await _ioGate.WaitAsync().ConfigureAwait(false);

      try
      {
         await CloseActiveStreamAsync(CancellationToken.None).ConfigureAwait(false);
      }
      finally
      {
         _ioGate.Release();
         _ioGate.Dispose();
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _ioGate.Wait();

      try
      {
         if (_stream is not null)
         {
            _stream.Flush();
            _stream.Dispose();
            _stream = null;
            _currentFilePath = null;
         }
      }
      finally
      {
         _ioGate.Release();
         _ioGate.Dispose();
      }
   }

   private async Task<List<AuditRecord>> ReadAllMatchingAsync(AuditQuery query, CancellationToken ct)
   {
      await _ioGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         if (_stream is not null)
         {
            await _stream.FlushAsync(ct).ConfigureAwait(false);
         }

         var files = GetLogFiles();
         var results = new List<AuditRecord>();

         for (var i = 0; i < files.Count; i++)
         {
            await using var stream = new FileStream(files[i], FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var reader = new StreamReader(stream, Encoding.UTF8);

            while (await reader.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
            {
               if (string.IsNullOrWhiteSpace(line))
               {
                  continue;
               }

               if (TryParseLine(line, out var record)
                  && record is not null
                  && AuditQueryMatcher.Matches(record, query))
               {
                  results.Add(record);
               }
            }
         }

         return results;
      }
      finally
      {
         _ioGate.Release();
      }
   }

   private void EnsureStream(int incomingBytes)
   {
      if (_stream is not null
         && _options.MaxFileSizeBytes > 0
         && _stream.Length + incomingBytes > _options.MaxFileSizeBytes)
      {
         _stream.Flush();
         _stream.Dispose();
         _stream = null;
         _currentFilePath = null;
      }

      if (_stream is null)
      {
         var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
         string candidatePath;

         do
         {
            _segmentCounter++;
            var fileName = string.Create(
               CultureInfo.InvariantCulture,
               $"{_options.FilePrefix}-{stamp}-{_segmentCounter:D8}.ndjson");

            candidatePath = Path.Combine(_options.DirectoryPath, fileName);
         }
         while (File.Exists(candidatePath));

         _currentFilePath = candidatePath;

         _stream = new FileStream(
            _currentFilePath,
            FileMode.Append,
            FileAccess.Write,
            FileShare.ReadWrite,
            bufferSize: 16384,
            useAsync: true);
      }
   }

   private async ValueTask CloseActiveStreamAsync(CancellationToken ct)
   {
      if (_stream is null)
      {
         return;
      }

      await _stream.FlushAsync(ct).ConfigureAwait(false);
      await _stream.DisposeAsync().ConfigureAwait(false);
      _stream = null;
      _currentFilePath = null;
   }

   private void ResetWriteBuffer()
   {
      if (_writeBuffer.Capacity > MaxRetainedWriteBufferCapacity)
      {
         _writeBuffer = new ArrayBufferWriter<byte>(512);
      }
      else
      {
         _writeBuffer.Clear();
      }
   }

   private static void ValidateFilePrefix(string? filePrefix)
   {
      if (string.IsNullOrWhiteSpace(filePrefix))
      {
         throw new ArgumentException("FilePrefix must not be empty.", nameof(filePrefix));
      }

      if (filePrefix is "." or ".."
         || filePrefix.Contains("..", StringComparison.Ordinal)
         || filePrefix.IndexOfAny(['/', '\\', '*', '?', ':']) >= 0
         || filePrefix.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
      {
         throw new ArgumentException($"FilePrefix '{filePrefix}' contains invalid path or wildcard characters.", nameof(filePrefix));
      }
   }

   private static bool TryParseLine(string line, out AuditRecord? record)
   {
      var byteCount = Encoding.UTF8.GetByteCount(line);
      Span<byte> stackBuffer = stackalloc byte[StackReadByteThreshold];
      using var owner = byteCount <= stackBuffer.Length
         ? new SpanOwner<byte>(stackBuffer[..byteCount])
         : new SpanOwner<byte>(byteCount, clearArray: false);

      var written = Encoding.UTF8.GetBytes(line.AsSpan(), owner.Span);
      return AuditNdjsonCodec.TryDeserializeLine(owner.Span[..written], out record);
   }
}
