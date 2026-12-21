using System.Diagnostics;
using System.Globalization;
using System.Runtime.ExceptionServices;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Security;
using Beskar.Audit.Telemetry;
using Beskar.Memory.Pools;

namespace Beskar.Audit.Recording;

/// <summary>
/// High-performance, NativeAOT-safe audit recorder executing source-generated UTF-8 serializers,
/// pooled JSON writers, GDPR crypto-shredding protectors, ambient enrichers, hash chaining, and telemetry.
/// </summary>
public sealed class AuditRecorder : IAuditRecorder
{
   private const int HashStripeCount = 32;

   private static readonly ReadOnlyMemory<byte> EmptyJsonObjectUtf8 = "{}"u8.ToArray();

   private static readonly DisposableObjectPool<AuditJsonBufferState> JsonBufferPool = new(
      new ObjectPoolOptions<AuditJsonBufferState>
      {
         FactoryFunc = static () => new AuditJsonBufferState(),
         ReturnFunc = static state => state.TryReset(),
         MaxSize = 128
      });

   private readonly IAuditSink _sink;
   private readonly AuditRecorderOptions _options;
   private readonly IAuditRedactor _redactor;
   private readonly IAuditPersonalDataProtector? _protector;
   private readonly IAuditContextEnricher[] _enrichers;
   private readonly IAuditHasher _hasher;
   private readonly IAuditHashStateStore _hashStore;
   private readonly AuditMetrics _metrics;
   private readonly SemaphoreSlim[] _hashGates;

   /// <summary>Creates a new <see cref="AuditRecorder"/> backed by <paramref name="sink"/>.</summary>
   public AuditRecorder(
      IAuditSink sink,
      AuditRecorderOptions? options = null,
      IAuditRedactor? redactor = null,
      IEnumerable<IAuditContextEnricher>? enrichers = null,
      IAuditHasher? hasher = null,
      IAuditHashStateStore? hashStateStore = null,
      IAuditPersonalDataProtector? personalDataProtector = null,
      AuditMetrics? metrics = null)
   {
      _sink = sink ?? throw new ArgumentNullException(nameof(sink));
      _options = options ?? new AuditRecorderOptions();
      _redactor = redactor ?? DefaultAuditRedactor.Instance;
      _protector = personalDataProtector;
      _enrichers = MaterializeEnrichers(enrichers);
      _hasher = hasher ?? Sha256AuditHasher.Instance;
      _hashStore = hashStateStore ?? new InMemoryAuditHashStateStore();
      _metrics = metrics ?? AuditMetrics.Shared;
      _hashGates = CreateHashGates();
   }

   /// <inheritdoc />
   public ValueTask<AuditRecord> RecordAsync<TEvent>(
      in TEvent auditEvent,
      AuditExtraFieldsAction? extraFields = null,
      AuditSeverity? severityOverride = null,
      CancellationToken ct = default)
      where TEvent : IAuditEvent<TEvent>
   {
      var startTimestamp = _options.TimeProvider.GetTimestamp();
      var context = ResolveContext(out var activeOperation);
      var metadata = auditEvent.ExtractMetadata(_redactor);
      var payloadUtf8 = SerializePayloadUtf8(in auditEvent, _redactor, _protector);
      var extraUtf8 = SerializeExtraFieldsUtf8(extraFields);
      var language = context.Language ?? _options.DefaultLanguage;
      var message = string.IsNullOrEmpty(language)
         ? auditEvent.FormatMessage(_redactor)
         : auditEvent.FormatMessage(language, _redactor);

      var record = CreateRecord(
         eventCode: TEvent.EventCode,
         eventVersion: TEvent.EventVersion,
         category: TEvent.EventCategory,
         severity: severityOverride ?? TEvent.DefaultSeverity,
         scopeType: metadata.ScopeType,
         scopeId: metadata.ScopeId,
         actorId: metadata.ActorId,
         targetId: metadata.TargetId,
         subjectId: metadata.SubjectId,
         message: message,
         payloadUtf8: payloadUtf8,
         extraUtf8: extraUtf8,
         in context,
         inheritActorFromContext: true);

      return WriteAndTrackAsync(record, startTimestamp, activeOperation, ct);
   }

   /// <inheritdoc />
   public ValueTask<AuditRecord?> RecordDiffAsync<TDiff>(
      string? scopeType,
      string? scopeId,
      string? actorId,
      string? targetId,
      in TDiff before,
      in TDiff after,
      AuditExtraFieldsAction? extraFields = null,
      string? message = null,
      bool recordWhenUnchanged = false,
      string? subjectId = null,
      CancellationToken ct = default)
      where TDiff : IAuditDiffable<TDiff>
   {
      var startTimestamp = _options.TimeProvider.GetTimestamp();
      var effectiveSubject = subjectId ?? targetId ?? actorId;
      var changedCount = 0;
      ReadOnlyMemory<byte> payloadUtf8;

      using (var rental = JsonBufferPool.Rent())
      {
         var state = rental.Value;
         var writer = state.Writer;

         writer.WriteStartObject();
         writer.WritePropertyName("changes"u8);
         writer.WriteStartObject();
         changedCount = TDiff.WriteDiffJson(writer, in before, in after, _redactor, _protector, effectiveSubject);
         writer.WriteEndObject();
         writer.WriteNumber("changedCount"u8, changedCount);
         writer.WriteEndObject();
         writer.Flush();

         if (changedCount == 0 && !recordWhenUnchanged)
         {
            return ValueTask.FromResult<AuditRecord?>(null);
         }

         payloadUtf8 = state.Buffer.WrittenSpan.ToArray();
      }

      var context = ResolveContext(out var activeOperation);
      var extraUtf8 = SerializeExtraFieldsUtf8(extraFields);
      var effectiveScopeType = scopeType ?? TDiff.DefaultScopeType ?? TDiff.DiffCategory;
      var effectiveMessage = message
         ?? string.Create(CultureInfo.InvariantCulture, $"{TDiff.DiffEventCode} ({changedCount} field(s) changed)");

      var record = CreateRecord(
         eventCode: TDiff.DiffEventCode,
         eventVersion: TDiff.DiffEventVersion,
         category: TDiff.DiffCategory,
         severity: TDiff.DiffSeverity,
         scopeType: effectiveScopeType,
         scopeId: scopeId,
         actorId: actorId,
         targetId: targetId,
         subjectId: effectiveSubject,
         message: effectiveMessage,
         payloadUtf8: payloadUtf8,
         extraUtf8: extraUtf8,
         in context,
         inheritActorFromContext: true);

      return WriteAndTrackNullableAsync(record, startTimestamp, activeOperation, ct);
   }

   /// <inheritdoc />
   public ValueTask<AuditRecord> RecordRawAsync(
      string eventCode,
      string? scopeType = null,
      string? scopeId = null,
      string? actorId = null,
      string? targetId = null,
      AuditExtraFieldsAction? fields = null,
      string? message = null,
      AuditSeverity severity = AuditSeverity.Info,
      string? category = null,
      CancellationToken ct = default)
      => RecordRawCoreAsync(
         eventCode,
         scopeType,
         scopeId,
         actorId,
         targetId,
         fields,
         message,
         severity,
         category,
         isOperationSummary: false,
         ct);

   internal ValueTask<AuditRecord> RecordOperationSummaryAsync(
      string eventCode,
      string? scopeType,
      string? scopeId,
      string? actorId,
      string? targetId,
      AuditExtraFieldsAction? fields,
      string? message,
      AuditSeverity severity,
      string? category,
      CancellationToken ct)
      => RecordRawCoreAsync(
         eventCode,
         scopeType,
         scopeId,
         actorId,
         targetId,
         fields,
         message,
         severity,
         category,
         isOperationSummary: true,
         ct);

   private ValueTask<AuditRecord> RecordRawCoreAsync(
      string eventCode,
      string? scopeType,
      string? scopeId,
      string? actorId,
      string? targetId,
      AuditExtraFieldsAction? fields,
      string? message,
      AuditSeverity severity,
      string? category,
      bool isOperationSummary,
      CancellationToken ct)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(eventCode);

      var startTimestamp = _options.TimeProvider.GetTimestamp();
      var context = ResolveContext(out var activeOperation);

      if (isOperationSummary)
      {
         activeOperation = null;
      }

      var resolvedCategory = !string.IsNullOrWhiteSpace(category)
         ? category
         : ExtractCategory(eventCode);

      var payloadUtf8 = SerializeExtraFieldsUtf8(fields);

      if (payloadUtf8.IsEmpty)
      {
         payloadUtf8 = EmptyJsonObjectUtf8;
      }

      var record = CreateRecord(
         eventCode: eventCode,
         eventVersion: 1,
         category: resolvedCategory,
         severity: severity,
         scopeType: scopeType ?? resolvedCategory,
         scopeId: scopeId,
         actorId: actorId,
         targetId: targetId,
         subjectId: null,
         message: message,
         payloadUtf8: payloadUtf8,
         extraUtf8: ReadOnlyMemory<byte>.Empty,
         in context,
         inheritActorFromContext: !isOperationSummary);

      return WriteAndTrackAsync(record, startTimestamp, activeOperation, ct);
   }

   /// <inheritdoc />
   public IAuditOperationScope BeginOperation(
      string operationName,
      string? scopeType = null,
      string? scopeId = null,
      string? actorId = null,
      string? targetId = null,
      string? category = null,
      AuditSeverity severity = AuditSeverity.Info)
      => new AuditOperationScope(
         this,
         operationName,
         scopeType,
         scopeId,
         actorId,
         targetId,
         category,
         severity,
         _options.EnableTracing,
         _options.TimeProvider);

   private AuditContextData ResolveContext(out AuditOperationScope? activeOperation)
   {
      AuditContextData context = default;

      for (var i = 0; i < _enrichers.Length; i++)
      {
         _enrichers[i].Enrich(ref context);
      }

      activeOperation = AuditOperationScope.Current;
      var ambient = AuditAmbientContext.Current;

      if (activeOperation is not null)
      {
         context.OperationId ??= ambient.OperationId ?? activeOperation.OperationId;
         context.CorrelationId ??= ambient.CorrelationId ?? activeOperation.OperationId.Value.ToString("N", CultureInfo.InvariantCulture);
         context.ActorId ??= ambient.ActorId ?? activeOperation.ActorId;
      }
      else
      {
         context.OperationId ??= ambient.OperationId;
         context.CorrelationId ??= ambient.CorrelationId;
         context.ActorId ??= ambient.ActorId;
      }

      context.TraceId ??= ambient.TraceId;
      context.ClientIp ??= ambient.ClientIp;
      context.UserAgent ??= ambient.UserAgent;
      context.Language ??= ambient.Language;

      return context;
   }

   private AuditRecord CreateRecord(
      string eventCode,
      int eventVersion,
      string category,
      AuditSeverity severity,
      string? scopeType,
      string? scopeId,
      string? actorId,
      string? targetId,
      string? subjectId,
      string? message,
      ReadOnlyMemory<byte> payloadUtf8,
      ReadOnlyMemory<byte> extraUtf8,
      in AuditContextData context,
      bool inheritActorFromContext)
   {
      var resolvedActor = string.IsNullOrEmpty(actorId) && inheritActorFromContext ? context.ActorId : actorId;
      var nowUtc = _options.TimeProvider.GetUtcNow();
      var recordId = AuditRecordId.NewId(nowUtc);

      return new AuditRecord
      {
         Id = recordId,
         OccurredAtUtc = nowUtc,
         EventCode = eventCode,
         EventVersion = eventVersion,
         Category = category,
         Severity = severity,
         ScopeType = scopeType,
         ScopeId = scopeId,
         ActorId = resolvedActor,
         TargetId = targetId,
         SubjectId = subjectId,
         Message = message,
         PayloadUtf8 = payloadUtf8,
         ExtraUtf8 = extraUtf8,
         TraceId = context.TraceId,
         CorrelationId = context.CorrelationId,
         OperationId = context.OperationId,
         ClientIp = context.ClientIp,
         UserAgent = context.UserAgent
      };
   }

   private ValueTask<AuditRecord> WriteAndTrackAsync(
      AuditRecord draft,
      long startTimestamp,
      AuditOperationScope? activeOperation,
      CancellationToken ct)
   {
      if (_options.HashChainMode == AuditHashChainMode.InRecorder)
      {
         return WriteChainedAndTrackAsync(draft, startTimestamp, activeOperation, ct);
      }

      var activity = _options.EnableTracing
         ? AuditActivitySource.StartRecordActivity(draft.EventCode, draft.Severity, draft.ScopeType, draft.ScopeId)
         : null;

      ValueTask writeTask;

      try
      {
         writeTask = _sink.WriteAsync(draft, ct);
      }
      catch
      {
         _metrics.RecordSinkError("root");
         activity?.Dispose();
         throw;
      }

      if (writeTask.IsCompletedSuccessfully)
      {
         writeTask.GetAwaiter().GetResult();
         activeOperation?.IncrementChildCount();
         _metrics.RecordEvent(draft.EventCode, draft.Severity, _options.TimeProvider.GetElapsedTime(startTimestamp).TotalMilliseconds);
         activity?.Dispose();
         return ValueTask.FromResult(draft);
      }

      return AwaitWriteAsync(writeTask, draft, startTimestamp, _options.TimeProvider, _metrics, activeOperation, activity);

      static async ValueTask<AuditRecord> AwaitWriteAsync(
         ValueTask pending,
         AuditRecord rec,
         long ts,
         TimeProvider timeProvider,
         AuditMetrics metrics,
         AuditOperationScope? operation,
         Activity? act)
      {
         try
         {
            await pending.ConfigureAwait(false);
            operation?.IncrementChildCount();
            metrics.RecordEvent(rec.EventCode, rec.Severity, timeProvider.GetElapsedTime(ts).TotalMilliseconds);
            return rec;
         }
         catch
         {
            metrics.RecordSinkError("root");
            throw;
         }
         finally
         {
            act?.Dispose();
         }
      }
   }

   private ValueTask<AuditRecord> WriteChainedAndTrackAsync(
      AuditRecord draft,
      long startTimestamp,
      AuditOperationScope? activeOperation,
      CancellationToken ct)
   {
      var scopeKey = draft.ScopeKey;
      var gate = _hashGates[(int)(scopeKey.ComputeShardHash() & (HashStripeCount - 1))];

      if (ct.IsCancellationRequested || _sink is AuditSinkDispatcher || !gate.Wait(0))
      {
         return WriteChainedContendedAsync(gate, scopeKey, draft, startTimestamp, activeOperation, ct);
      }

      Activity? activity = null;

      try
      {
         var stamped = StampRecord(draft, scopeKey);

         activity = _options.EnableTracing
            ? AuditActivitySource.StartRecordActivity(stamped.EventCode, stamped.Severity, stamped.ScopeType, stamped.ScopeId)
            : null;

         var writeTask = _sink.WriteAsync(stamped, ct);

         if (writeTask.IsCompletedSuccessfully)
         {
            writeTask.GetAwaiter().GetResult();
            _hashStore.SetHead(scopeKey, new AuditChainHead(stamped.ScopeSequence, stamped.Hash));
            activeOperation?.IncrementChildCount();
            _metrics.RecordEvent(stamped.EventCode, stamped.Severity, _options.TimeProvider.GetElapsedTime(startTimestamp).TotalMilliseconds);
            activity?.Dispose();
            gate.Release();
            return ValueTask.FromResult(stamped);
         }

         return AwaitChainedWriteAsync(writeTask, gate, scopeKey, stamped, startTimestamp, _hashStore, _options.TimeProvider, _metrics, activeOperation, activity);
      }
      catch
      {
         _metrics.RecordSinkError("root");
         activity?.Dispose();
         gate.Release();
         throw;
      }

      static async ValueTask<AuditRecord> AwaitChainedWriteAsync(
         ValueTask pending,
         SemaphoreSlim heldGate,
         AuditScopeKey key,
         AuditRecord stampedRecord,
         long ts,
         IAuditHashStateStore hashStore,
         TimeProvider timeProvider,
         AuditMetrics metrics,
         AuditOperationScope? operation,
         Activity? act)
      {
         try
         {
            await pending.ConfigureAwait(false);
            hashStore.SetHead(key, new AuditChainHead(stampedRecord.ScopeSequence, stampedRecord.Hash));
            operation?.IncrementChildCount();
            metrics.RecordEvent(stampedRecord.EventCode, stampedRecord.Severity, timeProvider.GetElapsedTime(ts).TotalMilliseconds);
            return stampedRecord;
         }
         catch
         {
            metrics.RecordSinkError("root");
            throw;
         }
         finally
         {
            act?.Dispose();
            heldGate.Release();
         }
      }
   }

   private async ValueTask<AuditRecord> WriteChainedContendedAsync(
      SemaphoreSlim gate,
      AuditScopeKey scopeKey,
      AuditRecord draft,
      long startTimestamp,
      AuditOperationScope? activeOperation,
      CancellationToken ct)
   {
      await gate.WaitAsync(ct).ConfigureAwait(false);
      Activity? activity = null;

      try
      {
         var stamped = StampRecord(draft, scopeKey);

         activity = _options.EnableTracing
            ? AuditActivitySource.StartRecordActivity(stamped.EventCode, stamped.Severity, stamped.ScopeType, stamped.ScopeId)
            : null;

         if (_sink is AuditSinkDispatcher dispatcher)
         {
            var (anyCommitted, error) = await dispatcher.WriteWithCommitTrackingAsync(stamped, ct).ConfigureAwait(false);

            if (anyCommitted)
            {
               _hashStore.SetHead(scopeKey, new AuditChainHead(stamped.ScopeSequence, stamped.Hash));
            }

            if (error is not null)
            {
               _metrics.RecordSinkError("root");
               ExceptionDispatchInfo.Throw(error);
            }
         }
         else
         {
            await _sink.WriteAsync(stamped, ct).ConfigureAwait(false);
            _hashStore.SetHead(scopeKey, new AuditChainHead(stamped.ScopeSequence, stamped.Hash));
         }

         activeOperation?.IncrementChildCount();
         _metrics.RecordEvent(stamped.EventCode, stamped.Severity, _options.TimeProvider.GetElapsedTime(startTimestamp).TotalMilliseconds);
         return stamped;
      }
      catch
      {
         if (_sink is not AuditSinkDispatcher)
         {
            _metrics.RecordSinkError("root");
         }

         throw;
      }
      finally
      {
         activity?.Dispose();
         gate.Release();
      }
   }

   private AuditRecord StampRecord(AuditRecord draft, AuditScopeKey scopeKey)
   {
      var head = _hashStore.GetHead(scopeKey);
      var nextSequence = head.HasValue ? head.Value.LastSequence.Next() : AuditSequenceNumber.First;
      var previousHash = head.HasValue ? head.Value.LastHash : AuditHash.Genesis;

      var hash = _hasher.ComputeRecordHash(draft, nextSequence, previousHash);
      return draft.WithChainStamp(nextSequence, previousHash, hash);
   }

   private static SemaphoreSlim[] CreateHashGates()
   {
      var gates = new SemaphoreSlim[HashStripeCount];

      for (var i = 0; i < gates.Length; i++)
      {
         gates[i] = new SemaphoreSlim(1, 1);
      }

      return gates;
   }

   private ValueTask<AuditRecord?> WriteAndTrackNullableAsync(
      AuditRecord record,
      long startTimestamp,
      AuditOperationScope? activeOperation,
      CancellationToken ct)
   {
      var pending = WriteAndTrackAsync(record, startTimestamp, activeOperation, ct);

      if (pending.IsCompletedSuccessfully)
      {
         return ValueTask.FromResult<AuditRecord?>(pending.GetAwaiter().GetResult());
      }

      return AwaitNullableAsync(pending);

      static async ValueTask<AuditRecord?> AwaitNullableAsync(ValueTask<AuditRecord> inner)
         => await inner.ConfigureAwait(false);
   }

   private static ReadOnlyMemory<byte> SerializePayloadUtf8<TEvent>(
      in TEvent auditEvent,
      IAuditRedactor redactor,
      IAuditPersonalDataProtector? protector)
      where TEvent : IAuditEvent<TEvent>
   {
      using var rental = JsonBufferPool.Rent();
      var state = rental.Value;
      var writer = state.Writer;

      writer.WriteStartObject();
      auditEvent.WritePayloadJson(writer, redactor, protector);
      writer.WriteEndObject();
      writer.Flush();

      return state.Buffer.WrittenSpan.ToArray();
   }

   private static ReadOnlyMemory<byte> SerializeExtraFieldsUtf8(AuditExtraFieldsAction? action)
   {
      if (action is null)
      {
         return ReadOnlyMemory<byte>.Empty;
      }

      using var rental = JsonBufferPool.Rent();
      var state = rental.Value;
      var writer = state.Writer;

      writer.WriteStartObject();
      var extraWriter = new AuditExtraFieldsWriter(writer);
      action(ref extraWriter);
      writer.WriteEndObject();
      writer.Flush();

      return extraWriter.Count == 0
         ? ReadOnlyMemory<byte>.Empty
         : state.Buffer.WrittenSpan.ToArray();
   }

   private static string ExtractCategory(string eventCode)
   {
      var dotIndex = eventCode.IndexOf('.');
      return dotIndex > 0 ? eventCode[..dotIndex] : eventCode;
   }

   private static IAuditContextEnricher[] MaterializeEnrichers(IEnumerable<IAuditContextEnricher>? enrichers)
   {
      if (enrichers is null)
      {
         return [];
      }

      var list = new List<IAuditContextEnricher>();

      foreach (var enricher in enrichers)
      {
         // ReSharper disable once ConditionIsAlwaysTrueOrFalseAccordingToNullableAPIContract
         if (enricher is not null)
         {
            list.Add(enricher);
         }
      }

      return list.Count == 0 ? [] : [.. list];
   }
}
