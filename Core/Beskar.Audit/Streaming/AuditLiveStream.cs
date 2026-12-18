using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Streaming;

/// <summary>
/// Non-blocking in-process publish/subscribe hub implementing <see cref="IAuditLiveStream"/> and <see cref="IAuditSink"/>.
/// Slow subscribers drop oldest items and never stall audit recording.
/// </summary>
public sealed class AuditLiveStream(int defaultSubscriberCapacity = 256)
   : IAuditLiveStream, IAuditSink, IDisposable
{
   private readonly int _defaultSubscriberCapacity = Math.Max(1, defaultSubscriberCapacity);
   private readonly ConcurrentDictionary<long, AuditLiveSubscription> _subscribers = new();
   private long _nextSubscriberId;
   private int _disposed;

   /// <summary>Gets the number of active live subscribers.</summary>
   public int SubscriberCount => _subscribers.Count;

   /// <inheritdoc />
   public void Publish(AuditRecord record)
   {
      ArgumentNullException.ThrowIfNull(record);

      if (Volatile.Read(ref _disposed) != 0 || _subscribers.IsEmpty)
      {
         return;
      }

      foreach (var subscription in _subscribers.Values)
      {
         if (subscription.Matches(record))
         {
            subscription.Channel.Writer.TryWrite(record);
         }
      }
   }

   /// <inheritdoc />
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      Publish(record);
      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(records);

      if (Volatile.Read(ref _disposed) != 0 || _subscribers.IsEmpty || records.Count == 0)
      {
         return ValueTask.CompletedTask;
      }

      for (var i = 0; i < records.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(records[i]);
      }

      foreach (var subscription in _subscribers.Values)
      {
         for (var i = 0; i < records.Count; i++)
         {
            var record = records[i];

            if (subscription.Matches(record))
            {
               subscription.Channel.Writer.TryWrite(record);
            }
         }
      }

      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public IAsyncEnumerable<AuditRecord> SubscribeAsync(
      AuditScopeKey? scopeFilter = null,
      AuditSeverity? minSeverity = null,
      CancellationToken ct = default)
      => SubscribeAsync(scopeFilter, minSeverity, _defaultSubscriberCapacity, ct);

   /// <summary>Subscribes to live audit entries with an explicit bounded channel capacity.</summary>
   public IAsyncEnumerable<AuditRecord> SubscribeAsync(
      AuditScopeKey? scopeFilter,
      AuditSeverity? minSeverity,
      int bufferCapacity,
      CancellationToken ct = default)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return EmptyAsync();
      }

      var channel = Channel.CreateBounded<AuditRecord>(new BoundedChannelOptions(Math.Max(1, bufferCapacity))
      {
         SingleReader = true,
         SingleWriter = false,
         FullMode = BoundedChannelFullMode.DropOldest
      });

      var subscriberId = Interlocked.Increment(ref _nextSubscriberId);
      _subscribers[subscriberId] = new AuditLiveSubscription(channel, scopeFilter, minSeverity);

      if (Volatile.Read(ref _disposed) != 0)
      {
         RemoveSubscriber(subscriberId);
         return EmptyAsync();
      }

      var registration = ct.CanBeCanceled
         ? ct.Register(
            static state =>
            {
               var (hub, id) = ((AuditLiveStream, long))state!;
               hub.RemoveSubscriber(id);
            },
            (this, subscriberId))
         : default;

      return ReadSubscriptionAsync(subscriberId, channel, registration, ct);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      foreach (var entry in _subscribers)
      {
         if (_subscribers.TryRemove(entry.Key, out var subscription))
         {
            subscription.Channel.Writer.TryComplete();
         }
      }
   }

   private void RemoveSubscriber(long subscriberId)
   {
      if (_subscribers.TryRemove(subscriberId, out var subscription))
      {
         subscription.Channel.Writer.TryComplete();
      }
   }

   private async IAsyncEnumerable<AuditRecord> ReadSubscriptionAsync(
      long subscriberId,
      Channel<AuditRecord> channel,
      CancellationTokenRegistration registration,
      [EnumeratorCancellation] CancellationToken ct)
   {
      try
      {
         await foreach (var record in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
         {
            yield return record;
         }
      }
      finally
      {
         await registration.DisposeAsync().ConfigureAwait(false);
         RemoveSubscriber(subscriberId);
      }
   }

   private static async IAsyncEnumerable<AuditRecord> EmptyAsync()
   {
      await Task.CompletedTask;
      yield break;
   }
}
