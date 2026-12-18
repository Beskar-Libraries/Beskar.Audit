using BenchmarkDotNet.Attributes;
using Beskar.Audit.Benchmarks.Models;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Generated;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Benchmarks.Core;

[MemoryDiagnoser]
public class RecordingPipelineBenchmarks
{
   private BenchmarkMemberBannedEvent _event;
   private BenchmarkGuildConfig _before = null!;
   private BenchmarkGuildConfig _after = null!;

   private AuditRecorder _plainRecorder = null!;
   private AuditRecorder _chainedRecorder = null!;
   private AuditRecorder _cryptoRecorder = null!;
   private DefaultAuditRedactor _keyedRedactor = null!;

   [GlobalSetup]
   public void Setup()
   {
      _event = new BenchmarkMemberBannedEvent(
         GuildId: "g-42",
         ActorId: "u-mod-1",
         MemberId: "u-raider-99",
         SubjectId: "sub-99",
         MemberEmail: "raider@example.com",
         InternalToken: "tok_live_secret_123456",
         IpHash: "203.0.113.55",
         Reason: "Spam",
         DurationDays: 7);

      _before = new BenchmarkGuildConfig
      {
         Name = "Beskar HQ",
         MaxMembers = 500,
         RequireMfa = false,
         AllowedRegions = ["eu-west", "us-east"],
         RateLimits = new Dictionary<string, int>(StringComparer.Ordinal) { ["post"] = 30, ["upload"] = 10 }
      };

      _after = new BenchmarkGuildConfig
      {
         Name = "Beskar HQ Prime",
         MaxMembers = 1000,
         RequireMfa = true,
         AllowedRegions = ["eu-west", "eu-central", "us-east"],
         RateLimits = new Dictionary<string, int>(StringComparer.Ordinal) { ["post"] = 60, ["upload"] = 10, ["ban"] = 5 }
      };

      _plainRecorder = new AuditRecorder(
         NullAuditSink.Instance,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      _chainedRecorder = new AuditRecorder(
         NullAuditSink.Instance,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.InRecorder },
         hasher: Sha256AuditHasher.Instance,
         hashStateStore: new InMemoryAuditHashStateStore());

      _keyedRedactor = new DefaultAuditRedactor("benchmark-keyed-redactor-secret");
      var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      _cryptoRecorder = new AuditRecorder(
         NullAuditSink.Instance,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.InRecorder },
         redactor: _keyedRedactor,
         hasher: Sha256AuditHasher.Instance,
         hashStateStore: new InMemoryAuditHashStateStore(),
         personalDataProtector: protector);
   }

   [GlobalCleanup]
   public void Cleanup()
      => _keyedRedactor.Dispose();

   [Benchmark(Baseline = true)]
   public ValueTask<AuditRecord> RecordGeneratedPlain()
      => _plainRecorder.RecordAsync(in _event);

   [Benchmark]
   public ValueTask<AuditRecord> RecordGeneratedHashChained()
      => _chainedRecorder.RecordAsync(in _event);

   [Benchmark]
   public ValueTask<AuditRecord> RecordGeneratedCryptoShreddedAndChained()
      => _cryptoRecorder.RecordAsync(in _event);

   [Benchmark]
   public ValueTask<AuditRecord?> RecordGeneratedDiff()
      => _plainRecorder.RecordDiffAsync("guild", "g-42", "u-mod-1", "cfg-1", in _before, in _after);

   [Benchmark]
   public async ValueTask<AuditRecord> RecordNestedOperationTree()
   {
      await using var op = _plainRecorder.BeginOperation("guild.raid.cleanup", scopeType: "guild", scopeId: "g-42", category: "moderation");
      var record = await _plainRecorder.ForGuild("g-42").BenchmarkMemberBannedAsync(
         "u-mod-1", "u-raider-99", "sub-99", "raider@example.com", "tok_live", "203.0.113.55", "Spam", 7);

      await op.CompleteAsync();
      return record;
   }
}
