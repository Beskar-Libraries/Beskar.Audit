using System.Globalization;
using System.Runtime.CompilerServices;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.PostgreSql.Internal;
using Beskar.Audit.PostgreSql.Schema;
using Npgsql;

namespace Beskar.Audit.PostgreSql.Stores;

/// <summary>
/// Native, NativeAOT-compatible PostgreSQL <see cref="IAuditReader"/>, <see cref="IAuditPurgeable"/>,
/// and <see cref="IAuditCheckpointStore"/> backed directly by <see cref="NpgsqlDataSource"/>.
/// </summary>
public sealed class PostgresAuditReader : IAuditReader, IAuditPurgeable, IAuditCheckpointStore
{
   private readonly NpgsqlDataSource _dataSource;
   private readonly PostgresAuditTableLayout _layout;
   private readonly IAuditHasher _hasher;
   private readonly TimeProvider _timeProvider;

   private readonly string _insertCheckpointSql;
   private readonly string _selectLatestCheckpointSql;
   private readonly string _selectCheckpointsSql;

   /// <summary>Creates a native PostgreSQL reader backed by <paramref name="dataSource"/>.</summary>
   public PostgresAuditReader(
      NpgsqlDataSource dataSource,
      PostgresAuditSchemaOptions? options = null,
      IAuditHasher? hasher = null,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(dataSource);

      _dataSource = dataSource;
      _layout = new PostgresAuditTableLayout(options);
      _hasher = hasher ?? DefaultAuditHasher.Instance;
      _timeProvider = timeProvider ?? TimeProvider.System;

      _insertCheckpointSql =
         $"INSERT INTO {_layout.QualifiedCheckpointsTable} ({_layout.CheckpointColumnList}) "
         + "VALUES (@p_id, @p_st, @p_si, @p_seq, @p_hash, @p_signed, @p_kid, @p_alg, @p_sig)";

      _selectLatestCheckpointSql =
         $"SELECT {_layout.CheckpointColumnList} FROM {_layout.QualifiedCheckpointsTable} "
         + $"WHERE {_layout.ScopeType} = @p_st AND {_layout.ScopeId} = @p_si "
         + $"ORDER BY {_layout.UpToSequence} DESC, {_layout.SignedAtUtcTicks} DESC LIMIT 1";

      _selectCheckpointsSql =
         $"SELECT {_layout.CheckpointColumnList} FROM {_layout.QualifiedCheckpointsTable} "
         + $"WHERE {_layout.ScopeType} = @p_st AND {_layout.ScopeId} = @p_si "
         + $"ORDER BY {_layout.UpToSequence} ASC, {_layout.SignedAtUtcTicks} ASC";
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditRecord> QueryAsync(
      AuditQuery query,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var command = connection.CreateCommand();

      PostgresQuerySqlBuilder.PopulateSelectCommand(command, _layout, query);

      await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);

      while (await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         yield return ReadAuditRecord(reader);
      }
   }

   /// <inheritdoc />
   public ValueTask<AuditPage> QueryPageAsync(AuditQuery query, CancellationToken ct = default)
      => PostgresAuditPaging.QueryPageAsync(this, query, ct);

   /// <inheritdoc />
   public async ValueTask<long> CountAsync(AuditQuery query, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(query);

      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var command = connection.CreateCommand();

      PostgresQuerySqlBuilder.PopulateCountCommand(command, _layout, query);

      var scalar = await command.ExecuteScalarAsync(ct).ConfigureAwait(false);

      return scalar is long count ? count : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
   }

   /// <inheritdoc />
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(
      AuditScopeKey scope,
      CancellationToken ct = default)
      => VerifyChainAsync(scope, expectedCheckpoint: null, checkpointVerifier: null, ct);

   /// <summary>
   /// Verifies the complete hash chain for <paramref name="scope"/>, optionally validating against
   /// a cryptographically signed <paramref name="expectedCheckpoint"/>.
   /// </summary>
   public ValueTask<AuditChainVerificationResult> VerifyChainAsync(
      AuditScopeKey scope,
      AuditCheckpoint? expectedCheckpoint,
      IAuditCheckpointSigner? checkpointVerifier = null,
      CancellationToken ct = default)
      => PostgresChainVerificationHelper.VerifyCheckedRangeAsync(
         scope,
         QueryChainOrderedAsync(scope, minSequenceExclusive: 0, ct),
         AuditSequenceNumber.First,
         AuditHash.Genesis,
         expectedCheckpoint,
         checkpointVerifier,
         _hasher,
         ct);

   /// <summary>
   /// Loads the latest persisted checkpoint for <paramref name="scope"/> and verifies the scope's hash chain against it.
   /// </summary>
   public async ValueTask<AuditChainVerificationResult> VerifyChainWithLatestCheckpointAsync(
      AuditScopeKey scope,
      IAuditCheckpointSigner checkpointVerifier,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(checkpointVerifier);

      var checkpoint = await GetLatestCheckpointAsync(scope, ct).ConfigureAwait(false);

      return await VerifyChainAsync(scope, checkpoint, checkpointVerifier, ct).ConfigureAwait(false);
   }

   /// <summary>
   /// Performs O(delta) verification starting after a cryptographically verified <paramref name="startCheckpoint"/>.
   /// </summary>
   public async ValueTask<AuditChainVerificationResult> VerifyRangeFromCheckpointAsync(
      AuditCheckpoint startCheckpoint,
      IAuditCheckpointSigner checkpointVerifier,
      AuditCheckpoint? endCheckpoint = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(startCheckpoint);
      ArgumentNullException.ThrowIfNull(checkpointVerifier);

      if (!PostgresChainVerificationHelper.VerifyCheckpointSignature(startCheckpoint, checkpointVerifier, _hasher))
      {
         return AuditChainVerificationResult.Failed(
            0,
            AuditSequenceNumber.Genesis,
            AuditHash.Empty,
            null,
            AuditChainFailureReason.InvalidSignature,
            "Start checkpoint cryptographic signature is invalid.");
      }

      if (endCheckpoint is not null && !endCheckpoint.Scope.Equals(startCheckpoint.Scope))
      {
         return AuditChainVerificationResult.Failed(
            0,
            startCheckpoint.UpToSequence,
            startCheckpoint.HeadHash,
            null,
            AuditChainFailureReason.CheckpointMismatch,
            "End checkpoint scope does not match start checkpoint scope.");
      }

      return await PostgresChainVerificationHelper.VerifyCheckedRangeAsync(
         startCheckpoint.Scope,
         QueryChainOrderedAsync(startCheckpoint.Scope, startCheckpoint.UpToSequence.Value, ct),
         startCheckpoint.UpToSequence.Next(),
         startCheckpoint.HeadHash,
         endCheckpoint,
         checkpointVerifier,
         _hasher,
         ct).ConfigureAwait(false);
   }

   /// <summary>
   /// Creates and stores a cryptographically signed <see cref="AuditCheckpoint"/> anchoring the latest chain head
   /// for <paramref name="scope"/>.
   /// </summary>
   public async ValueTask<AuditCheckpoint?> CreateAndStoreCheckpointAsync(
      AuditScopeKey scope,
      IAuditCheckpointSigner signer,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(signer);

      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var transaction = await connection.BeginTransactionAsync(ct).ConfigureAwait(false);

      long latestSequence;
      string? latestHashText;

      await using (var latestCommand = connection.CreateCommand())
      {
         latestCommand.Transaction = transaction;
         PostgresQuerySqlBuilder.PopulateLatestHashedEntryCommand(latestCommand, _layout, scope);

         await using var reader = await latestCommand.ExecuteReaderAsync(ct).ConfigureAwait(false);

         if (!await reader.ReadAsync(ct).ConfigureAwait(false))
         {
            return null;
         }

         latestSequence = reader.GetInt64(0);
         latestHashText = reader.IsDBNull(1) ? null : reader.GetString(1);
      }

      if (!AuditHash.TryParse(latestHashText, CultureInfo.InvariantCulture, out var headHash))
      {
         return null;
      }

      if (latestSequence <= 0)
      {
         await using var countCommand = connection.CreateCommand();
         countCommand.Transaction = transaction;
         PostgresQuerySqlBuilder.PopulateCountHashedEntriesCommand(countCommand, _layout, scope);

         var scalar = await countCommand.ExecuteScalarAsync(ct).ConfigureAwait(false);
         latestSequence = scalar is long count ? count : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
      }

      var checkpoint = PostgresChainVerificationHelper.CreateCheckpoint(
         scope,
         new AuditSequenceNumber(latestSequence),
         headHash,
         signer,
         _hasher,
         _timeProvider.GetUtcNow());

      await SaveCheckpointCoreAsync(connection, transaction, checkpoint, ct).ConfigureAwait(false);
      await transaction.CommitAsync(ct).ConfigureAwait(false);

      return checkpoint;
   }

   /// <inheritdoc />
   public async ValueTask SaveCheckpointAsync(AuditCheckpoint checkpoint, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(checkpoint);

      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await SaveCheckpointCoreAsync(connection, transaction: null, checkpoint, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<AuditCheckpoint?> GetLatestCheckpointAsync(
      AuditScopeKey scope,
      CancellationToken ct = default)
   {
      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var command = new NpgsqlCommand(_selectLatestCheckpointSql, connection);

      command.Parameters.Add(new NpgsqlParameter<string>("p_st", scope.ScopeType ?? string.Empty));
      command.Parameters.Add(new NpgsqlParameter<string>("p_si", scope.ScopeId ?? AuditScopeKey.GlobalCanonicalValue));

      await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);

      if (!await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         return null;
      }

      return ReadCheckpoint(reader);
   }

   /// <inheritdoc />
   public async IAsyncEnumerable<AuditCheckpoint> GetCheckpointsAsync(
      AuditScopeKey scope,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var command = new NpgsqlCommand(_selectCheckpointsSql, connection);

      command.Parameters.Add(new NpgsqlParameter<string>("p_st", scope.ScopeType ?? string.Empty));
      command.Parameters.Add(new NpgsqlParameter<string>("p_si", scope.ScopeId ?? AuditScopeKey.GlobalCanonicalValue));

      await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);

      while (await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         yield return ReadCheckpoint(reader);
      }
   }

   /// <inheritdoc />
   public async ValueTask<long> PurgeExpiredAsync(
      AuditRetentionPolicy policy,
      DateTimeOffset? nowUtc = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(policy);

      var now = nowUtc ?? _timeProvider.GetUtcNow();
      var holds = ExtractLegalHolds(policy);
      var overriddenCategories = ExtractKeys(policy.CategoryRetention);
      var totalDeleted = 0L;

      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var transaction = await connection.BeginTransactionAsync(ct).ConfigureAwait(false);

      foreach (var entry in policy.CategoryRetention)
      {
         if (!TryComputeCutoffTicks(now, entry.Value, out var cutoffTicks))
         {
            continue;
         }

         await using var command = connection.CreateCommand();
         command.Transaction = transaction;
         PostgresQuerySqlBuilder.PopulateCategoryPurgeCommand(command, _layout, entry.Key, cutoffTicks, holds);

         totalDeleted += await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      var allSeverities = AuditSeverity.GetAllValues();

      for (var i = 0; i < allSeverities.Length; i++)
      {
         var severity = allSeverities[i];
         var ttl = policy.SeverityRetention.TryGetValue(severity, out var configuredTtl)
            ? configuredTtl
            : policy.DefaultRetention;

         if (!TryComputeCutoffTicks(now, ttl, out var cutoffTicks))
         {
            continue;
         }

         await using var command = connection.CreateCommand();
         command.Transaction = transaction;
         PostgresQuerySqlBuilder.PopulateSeverityPurgeCommand(
            command,
            _layout,
            severity,
            cutoffTicks,
            overriddenCategories,
            holds);

         totalDeleted += await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      if (TryComputeCutoffTicks(now, policy.DefaultRetention, out var defaultCutoffTicks))
      {
         var definedSeverities = new short[allSeverities.Length];

         for (var i = 0; i < allSeverities.Length; i++)
         {
            definedSeverities[i] = (short)allSeverities[i];
         }

         await using var command = connection.CreateCommand();
         command.Transaction = transaction;
         PostgresQuerySqlBuilder.PopulateUndefinedSeverityPurgeCommand(
            command,
            _layout,
            definedSeverities,
            defaultCutoffTicks,
            overriddenCategories,
            holds);

         totalDeleted += await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      await transaction.CommitAsync(ct).ConfigureAwait(false);

      return totalDeleted;
   }

   private async IAsyncEnumerable<PostgresVerifiedRecord> QueryChainOrderedAsync(
      AuditScopeKey scope,
      long minSequenceExclusive,
      [EnumeratorCancellation] CancellationToken ct = default)
   {
      await using var connection = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var command = connection.CreateCommand();

      PostgresQuerySqlBuilder.PopulateScopeChainCommand(command, _layout, scope, minSequenceExclusive);

      await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);

      while (await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         var rawSeverityValue = reader.GetInt16(6);
         var isInvalidSeverity = rawSeverityValue is < byte.MinValue or > byte.MaxValue
            || !((AuditSeverity)(byte)rawSeverityValue).IsFastDefined();

         yield return new PostgresVerifiedRecord(ReadAuditRecord(reader), isInvalidSeverity);
      }
   }

   private async ValueTask SaveCheckpointCoreAsync(
      NpgsqlConnection connection,
      NpgsqlTransaction? transaction,
      AuditCheckpoint checkpoint,
      CancellationToken ct)
   {
      await using var command = new NpgsqlCommand(_insertCheckpointSql, connection, transaction);

      command.Parameters.Add(new NpgsqlParameter<Guid>("p_id", checkpoint.Id.Value));
      command.Parameters.Add(new NpgsqlParameter<string>("p_st", checkpoint.Scope.ScopeType ?? string.Empty));
      command.Parameters.Add(new NpgsqlParameter<string>("p_si", checkpoint.Scope.ScopeId ?? AuditScopeKey.GlobalCanonicalValue));
      command.Parameters.Add(new NpgsqlParameter<long>("p_seq", checkpoint.UpToSequence.Value));
      command.Parameters.Add(new NpgsqlParameter<string>("p_hash", checkpoint.HeadHash.Value));
      command.Parameters.Add(new NpgsqlParameter<long>("p_signed", checkpoint.SignedAtUtc.UtcTicks));
      command.Parameters.Add(new NpgsqlParameter<string>("p_kid", checkpoint.KeyId));
      command.Parameters.Add(new NpgsqlParameter<string>("p_alg", checkpoint.Algorithm.ToFastString()));
      command.Parameters.Add(new NpgsqlParameter<string>("p_sig", checkpoint.SignatureBase64));

      await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
   }

   private static AuditRecord ReadAuditRecord(NpgsqlDataReader reader)
   {
      var rawSeverityValue = reader.GetInt16(6);
      var severity = rawSeverityValue is >= byte.MinValue and <= byte.MaxValue
         && ((AuditSeverity)(byte)rawSeverityValue).IsFastDefined()
         ? (AuditSeverity)(byte)rawSeverityValue
         : AuditSeverity.Info;

      var previousHashText = reader.IsDBNull(20) ? null : reader.GetString(20);
      var hashText = reader.IsDBNull(21) ? null : reader.GetString(21);

      var previousHash = AuditHash.TryParse(previousHashText, CultureInfo.InvariantCulture, out var parsedPrevious)
         ? parsedPrevious
         : AuditHash.Empty;

      var hash = AuditHash.TryParse(hashText, CultureInfo.InvariantCulture, out var parsedHash)
         ? parsedHash
         : AuditHash.Empty;

      return new AuditRecord
      {
         Id = new AuditRecordId(reader.GetGuid(0)),
         OccurredAtUtc = new DateTimeOffset(reader.GetInt64(1), TimeSpan.Zero),
         ScopeSequence = new AuditSequenceNumber(reader.GetInt64(2)),
         EventCode = reader.GetString(3),
         EventVersion = reader.GetInt32(4),
         Category = reader.GetString(5),
         Severity = severity,
         ScopeType = reader.IsDBNull(7) ? null : reader.GetString(7),
         ScopeId = reader.IsDBNull(8) ? null : reader.GetString(8),
         ActorId = reader.IsDBNull(9) ? null : reader.GetString(9),
         TargetId = reader.IsDBNull(10) ? null : reader.GetString(10),
         SubjectId = reader.IsDBNull(11) ? null : reader.GetString(11),
         Message = reader.IsDBNull(12) ? null : reader.GetString(12),
         PayloadJson = reader.GetString(13),
         ExtraJson = reader.IsDBNull(14) ? null : reader.GetString(14),
         TraceId = reader.IsDBNull(15) ? null : reader.GetString(15),
         CorrelationId = reader.IsDBNull(16) ? null : reader.GetString(16),
         OperationId = reader.IsDBNull(17) ? null : new AuditOperationId(reader.GetGuid(17)),
         ClientIp = reader.IsDBNull(18) ? null : reader.GetString(18),
         UserAgent = reader.IsDBNull(19) ? null : reader.GetString(19),
         PreviousHash = previousHash,
         Hash = hash
      };
   }

   private static AuditCheckpoint ReadCheckpoint(NpgsqlDataReader reader)
   {
      var rawScopeType = reader.GetString(1);
      var rawScopeId = reader.GetString(2);

      var scopeType = string.IsNullOrEmpty(rawScopeType) ? null : rawScopeType;
      var scopeId = scopeType is null && string.Equals(rawScopeId, AuditScopeKey.GlobalCanonicalValue, StringComparison.Ordinal)
         ? null
         : rawScopeId;

      var hash = AuditHash.TryParse(reader.GetString(4), CultureInfo.InvariantCulture, out var parsedHash)
         ? parsedHash
         : AuditHash.Empty;

      var algorithm = AuditCheckpointAlgorithm.TryFastParseCase(reader.GetString(7), out var parsedAlgorithm)
         ? parsedAlgorithm
         : AuditCheckpointAlgorithm.HmacSha256;

      return new AuditCheckpoint(
         new AuditCheckpointId(reader.GetGuid(0)),
         new AuditScopeKey(scopeType, scopeId),
         new AuditSequenceNumber(reader.GetInt64(3)),
         hash,
         new DateTimeOffset(reader.GetInt64(5), TimeSpan.Zero),
         reader.GetString(6),
         algorithm,
         reader.GetString(8));
   }

   private static bool TryComputeCutoffTicks(DateTimeOffset now, TimeSpan ttl, out long cutoffTicks)
   {
      if (ttl <= TimeSpan.Zero || ttl == TimeSpan.MaxValue)
      {
         cutoffTicks = 0;
         return false;
      }

      var availableTicks = now.UtcTicks - DateTimeOffset.MinValue.UtcTicks;

      if (ttl.Ticks > availableTicks)
      {
         cutoffTicks = 0;
         return false;
      }

      cutoffTicks = now.UtcTicks - ttl.Ticks;
      return true;
   }

   private static AuditScopeKey[] ExtractLegalHolds(AuditRetentionPolicy policy)
   {
      if (policy.LegalHoldScopes.Count == 0)
      {
         return [];
      }

      var holds = new AuditScopeKey[policy.LegalHoldScopes.Count];
      policy.LegalHoldScopes.CopyTo(holds);

      return holds;
   }

   private static string[] ExtractKeys(Dictionary<string, TimeSpan> dictionary)
   {
      if (dictionary.Count == 0)
      {
         return [];
      }

      var keys = new string[dictionary.Count];
      dictionary.Keys.CopyTo(keys, 0);

      return keys;
   }
}
