using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Outbox;
using Beskar.Audit.EntityFrameworkCore.Stores;
using Beskar.Audit.EntityFrameworkCore.Tests.Helpers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Outbox;

public sealed class EfCoreOutboxJsonCodecTests
{
   [Test]
   [Arguments("""{"id":"not-a-guid","code":"a.b"}""")]
   [Arguments("""{"id":123,"code":"a.b"}""")]
   [Arguments("""{"ts":"not-a-date","code":"a.b"}""")]
   [Arguments("""{"ts":12345,"code":"a.b"}""")]
   [Arguments("""{}""")]
   [Arguments("""{"code":""}""")]
   [Arguments("""{"code":42}""")]
   [Arguments("""{"code":"a.b","ver":0}""")]
   [Arguments("""{"code":"a.b","ver":-5}""")]
   [Arguments("""{"code":"a.b","ver":"1"}""")]
   [Arguments("""{"code":"a.b","cat":123}""")]
   [Arguments("""{"code":"a.b","cat":null}""")]
   [Arguments("""{"code":"a.b","sev":256}""")]
   [Arguments("""{"code":"a.b","sev":-1}""")]
   [Arguments("""{"code":"a.b","sev":"info"}""")]
   [Arguments("""{"code":"a.b","seq":-1}""")]
   [Arguments("""{"code":"a.b","seq":"1"}""")]
   [Arguments("""{"code":"a.b","op":"not-a-guid"}""")]
   [Arguments("""{"code":"a.b","op":999}""")]
   [Arguments("""{"code":"a.b","ph":"not-a-hash"}""")]
   [Arguments("""{"code":"a.b","ph":123}""")]
   [Arguments("""{"code":"a.b","h":"short-hash"}""")]
   [Arguments("""{"code":"a.b","h":false}""")]
   [Arguments("""{"code":"a.b","pl":42}""")]
   [Arguments("""{"code":"a.b","st":1}""")]
   [Arguments("""{"code":"a.b","si":1}""")]
   [Arguments("""{"code":"a.b","act":1}""")]
   [Arguments("""{"code":"a.b","tgt":1}""")]
   [Arguments("""{"code":"a.b","sub":1}""")]
   [Arguments("""{"code":"a.b","msg":1}""")]
   [Arguments("""{"code":"a.b","ex":1}""")]
   [Arguments("""{"code":"a.b","tr":1}""")]
   [Arguments("""{"code":"a.b","cor":1}""")]
   [Arguments("""{"code":"a.b","ip":1}""")]
   [Arguments("""{"code":"a.b","ua":1}""")]
   public async Task MalformedFieldJsonFailsWithFormatException(string payloadLineJson)
   {
      var (result, delivered, errors) = await RelayRawJsonAsync(payloadLineJson);

      await Assert.That(result.Processed).IsEqualTo(0);
      await Assert.That(result.Failed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(0);
      await Assert.That(errors.Count).IsEqualTo(1);
      await Assert.That(errors[0]).IsTypeOf<FormatException>();
   }

   [Test]
   [Arguments("")]
   [Arguments("[1,2,3]")]
   [Arguments("\"just-a-string\"")]
   [Arguments("123")]
   [Arguments("""{"code":"a.b" """)]
   [Arguments("""{"code":"a.b"}{"extra":1}""")]
   [Arguments("""{"code":"a.b"} 123""")]
   [Arguments("""{"code":"a.b","unknown":{""")]
   public async Task TruncatedTrailingOrNonObjectJsonFailsWithFormatException(string payloadLineJson)
   {
      var (result, delivered, errors) = await RelayRawJsonAsync(payloadLineJson);

      await Assert.That(result.Processed).IsEqualTo(0);
      await Assert.That(result.Failed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(0);
      await Assert.That(errors.Count).IsEqualTo(1);
      await Assert.That(errors[0]).IsTypeOf<FormatException>();
   }

   [Test]
   public async Task UnknownSeverityByteFallsBackToInfo()
   {
      var (result, delivered, _) = await RelayRawJsonAsync("""{"code":"sev.unknown","sev":250}""");

      await Assert.That(result.Processed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(1);
      await Assert.That(delivered[0].Severity).IsEqualTo(AuditSeverity.Info);
   }

   [Test]
   [Arguments("""{"code":"pl.empty","pl":""}""")]
   [Arguments("""{"code":"pl.spaces","pl":"   "}""")]
   [Arguments("""{"code":"pl.null","pl":null}""")]
   public async Task BlankOrNullPayloadNormalizesToEmptyJsonObject(string payloadLineJson)
   {
      var (result, delivered, _) = await RelayRawJsonAsync(payloadLineJson);

      await Assert.That(result.Processed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(1);
      await Assert.That(delivered[0].PayloadJson).IsEqualTo("{}");
   }

   [Test]
   public async Task ExplicitNullOptionalFieldsAndEmptyHashesDeserializeCleanly()
   {
      const string json = """
         {
            "code":"nulls.ok",
            "ver":2,
            "cat":"ops",
            "st":null,
            "si":null,
            "act":null,
            "tgt":null,
            "sub":null,
            "msg":null,
            "ex":null,
            "tr":null,
            "cor":null,
            "op":null,
            "ip":null,
            "ua":null,
            "seq":0,
            "ph":null,
            "h":""
         }
         """;

      var (result, delivered, _) = await RelayRawJsonAsync(json);

      await Assert.That(result.Processed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(1);

      var record = delivered[0];

      await Assert.That(record.EventCode).IsEqualTo("nulls.ok");
      await Assert.That(record.EventVersion).IsEqualTo(2);
      await Assert.That(record.Category).IsEqualTo("ops");
      await Assert.That(record.ScopeType).IsNull();
      await Assert.That(record.ScopeId).IsNull();
      await Assert.That(record.OperationId).IsNull();
      await Assert.That(record.ScopeSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(record.PreviousHash.IsEmpty).IsTrue();
      await Assert.That(record.Hash.IsEmpty).IsTrue();
   }

   [Test]
   public async Task UnknownScalarNestedObjectAndArrayFieldsAreSkipped()
   {
      const string json = """
         {
            "unknownScalar":"skip-me",
            "unknownBool":true,
            "unknownNum":99,
            "unknownNull":null,
            "unknownObj":{"nested":{"deep":[1,2,3]}},
            "unknownArr":[1,{"k":"v"},[4,5]],
            "code":"skip.ok",
            "cat":"audit",
            "msg":"preserved"
         }
         """;

      var (result, delivered, _) = await RelayRawJsonAsync(json);

      await Assert.That(result.Processed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(1);
      await Assert.That(delivered[0].EventCode).IsEqualTo("skip.ok");
      await Assert.That(delivered[0].Category).IsEqualTo("audit");
      await Assert.That(delivered[0].Message).IsEqualTo("preserved");
   }

   [Test]
   public async Task LargePayloadExceedingOneKilobytePooledUtf8BufferRoundTripsIntact()
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();
      }

      var largeBlob = new string('Z', 2048);
      var largePayloadJson = string.Create(CultureInfo.InvariantCulture, $"{{\"blob\":\"{largeBlob}\"}}");
      var largeExtraJson = string.Create(CultureInfo.InvariantCulture, $"{{\"extra\":\"{new string('Y', 600)}\"}}");

      var sink = new EfCoreFactoryAuditSink<TestAuditDbContext>(
         factory,
         new EfCoreAuditSinkOptions { EnableOutbox = true },
         timeProvider: clock);

      await sink.WriteAsync(TestRecordFactory.Create(
         clock.GetUtcNow(),
         eventCode: "outbox.large",
         payloadJson: largePayloadJson,
         extraJson: largeExtraJson,
         message: "Large pooled payload"));

      var delivered = new List<AuditRecord>();
      var target = new CallbackOutboxSink((record, _) =>
      {
         delivered.Add(record);
         return ValueTask.CompletedTask;
      });

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         target,
         new EfCoreAuditOutboxRelayOptions { TimeProvider = clock });

      var result = await relay.ProcessBatchAsync();

      await Assert.That(result.Processed).IsEqualTo(1);
      await Assert.That(delivered.Count).IsEqualTo(1);
      await Assert.That(delivered[0].PayloadJson).IsEqualTo(largePayloadJson);
      await Assert.That(delivered[0].ExtraJson).IsEqualTo(largeExtraJson);
   }

   private static async ValueTask<(EfCoreAuditOutboxBatchResult Result, List<AuditRecord> Delivered, List<Exception> Errors)> RelayRawJsonAsync(
      string payloadLineJson)
   {
      var clock = new DeterministicTimeProvider();
      await using var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync();

      var options = new DbContextOptionsBuilder<TestAuditDbContext>()
         .UseSqlite(connection)
         .Options;

      var factory = new DelegateDbContextFactory<TestAuditDbContext>(() => new TestAuditDbContext(options));

      await using (var init = factory.CreateDbContext())
      {
         await init.Database.EnsureCreatedAsync();

         init.Set<AuditOutboxEntity>().Add(new AuditOutboxEntity
         {
            Id = Guid.CreateVersion7(clock.GetUtcNow()),
            AuditEntryId = Guid.CreateVersion7(clock.GetUtcNow()),
            PayloadLineJson = payloadLineJson,
            CreatedAtUtcTicks = clock.GetUtcNow().UtcTicks,
            NextAttemptAtUtcTicks = clock.GetUtcNow().UtcTicks
         });

         await init.SaveChangesAsync();
      }

      var delivered = new List<AuditRecord>();
      var errors = new List<Exception>();

      var target = new CallbackOutboxSink((record, _) =>
      {
         delivered.Add(record);
         return ValueTask.CompletedTask;
      });

      var relay = new EfCoreAuditOutboxRelay<TestAuditDbContext>(
         factory,
         target,
         new EfCoreAuditOutboxRelayOptions
         {
            TimeProvider = clock,
            OnDeliveryError = errors.Add
         });

      var result = await relay.ProcessBatchAsync();

      return (result, delivered, errors);
   }
}
