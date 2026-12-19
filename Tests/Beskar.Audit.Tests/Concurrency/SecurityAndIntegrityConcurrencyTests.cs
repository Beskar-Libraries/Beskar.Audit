using System.Collections.Concurrent;
using System.Globalization;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Integrity;
using Beskar.Audit.Security;

namespace Beskar.Audit.Tests.Concurrency;

public sealed class SecurityAndIntegrityConcurrencyTests
{
   [Test]
   public async Task InMemoryHashStateStoreHandlesParallelMultiScopeReadsWritesAndClear()
   {
      var store = new InMemoryAuditHashStateStore();
      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var tasks = new List<Task>(16);

      for (var worker = 0; worker < 16; worker++)
      {
         var workerId = worker;
         tasks.Add(Task.Run(async () =>
         {
            await startGate.Task.ConfigureAwait(false);

            for (var step = 1; step <= 40; step++)
            {
               var scope = new AuditScopeKey("tenant", $"w-{workerId}");
               var hash = AuditHash.Parse(
                  string.Create(CultureInfo.InvariantCulture, $"{workerId:x2}{step:x2}").PadRight(64, 'a'),
                  CultureInfo.InvariantCulture);

               store.SetHead(scope, new AuditChainHead(new AuditSequenceNumber(step), hash));
               var head = store.GetHead(scope);

               if (!head.HasValue || head.Value.LastSequence.Value != step)
               {
                  throw new InvalidOperationException("Unexpected state read for isolated scope.");
               }
            }
         }));
      }

      startGate.TrySetResult();
      await Task.WhenAll(tasks);

      for (var worker = 0; worker < 16; worker++)
      {
         var head = store.GetHead(new AuditScopeKey("tenant", $"w-{worker}"));
         await Assert.That(head).IsNotNull();
         await Assert.That(head!.Value.LastSequence.Value).IsEqualTo(40);
      }

      store.Clear();

      for (var worker = 0; worker < 16; worker++)
      {
         await Assert.That(store.GetHead(new AuditScopeKey("tenant", $"w-{worker}"))).IsNull();
      }
   }

   [Test]
   public async Task InMemorySubjectKeyStoreParallelGetOrCreateReturnsIdenticalKeyBytes()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var tasks = new Task<byte[]>[24];

      for (var i = 0; i < tasks.Length; i++)
      {
         tasks[i] = Task.Run(async () =>
         {
            await startGate.Task.ConfigureAwait(false);
            return keyStore.GetOrCreateKey("shared-subject");
         });
      }

      startGate.TrySetResult();
      var keys = await Task.WhenAll(tasks);
      var expected = keys[0];

      await Assert.That(expected.Length).IsEqualTo(32);

      for (var i = 1; i < keys.Length; i++)
      {
         await Assert.That(keys[i].SequenceEqual(expected)).IsTrue();
      }
   }

   [Test]
   public async Task InMemorySubjectKeyStoreConcurrentShredNeverRevivesShreddedSubject()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      _ = keyStore.GetOrCreateKey("target-subject");

      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var shredResults = new ConcurrentBag<bool>();
      var invalidOpCount = 0;
      var tasks = new List<Task>(24);

      for (var i = 0; i < 8; i++)
      {
         tasks.Add(Task.Run(async () =>
         {
            await startGate.Task.ConfigureAwait(false);
            shredResults.Add(keyStore.ShredSubject("target-subject"));
         }));
      }

      for (var i = 0; i < 8; i++)
      {
         tasks.Add(Task.Run(async () =>
         {
            await startGate.Task.ConfigureAwait(false);

            try
            {
               _ = keyStore.GetOrCreateKey("target-subject");
            }
            catch (InvalidOperationException)
            {
               Interlocked.Increment(ref invalidOpCount);
            }
         }));
      }

      for (var i = 0; i < 8; i++)
      {
         tasks.Add(Task.Run(async () =>
         {
            await startGate.Task.ConfigureAwait(false);
            _ = keyStore.TryGetKey("target-subject");
         }));
      }

      startGate.TrySetResult();
      await Task.WhenAll(tasks);

      await Assert.That(shredResults.Count(static x => x)).IsEqualTo(1);
      await Assert.That(keyStore.TryGetKey("target-subject")).IsNull();
      await Assert.That(() => keyStore.GetOrCreateKey("target-subject")).Throws<InvalidOperationException>();
      await Assert.That(invalidOpCount).IsGreaterThanOrEqualTo(0);
   }

   [Test]
   public async Task EcdsaAndHmacCheckpointSignersHandleParallelSignAndVerify()
   {
      using var ecdsa = new EcdsaAuditCheckpointSigner("es-par");
      using var hmac = new HmacAuditCheckpointSigner("parallel-hmac-secret", "hmac-par");
      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var tasks = Enumerable.Range(0, 16).Select(worker => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);
         var payload = BitConverter.GetBytes(worker);

         for (var i = 0; i < 10; i++)
         {
            var ecdsaSig = ecdsa.Sign(payload);
            var hmacSig = hmac.Sign(payload);

            if (!ecdsa.Verify(payload, ecdsaSig) || !hmac.Verify(payload, hmacSig))
            {
               return false;
            }
         }

         return true;
      })).ToArray();

      startGate.TrySetResult();
      var outcomes = await Task.WhenAll(tasks);

      await Assert.That(outcomes.All(static ok => ok)).IsTrue();
   }

   [Test]
   public async Task DefaultAuditRedactorHandlesParallelKeyedHashing()
   {
      using var redactor = new DefaultAuditRedactor("parallel-redactor-secret");
      var expected = redactor.Hash("deterministic-secret-input");
      var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      var tasks = Enumerable.Range(0, 24).Select(_ => Task.Run(async () =>
      {
         await startGate.Task.ConfigureAwait(false);

         for (var i = 0; i < 25; i++)
         {
            if (!string.Equals(redactor.Hash("deterministic-secret-input"), expected, StringComparison.Ordinal))
            {
               return false;
            }
         }

         return true;
      })).ToArray();

      startGate.TrySetResult();
      var outcomes = await Task.WhenAll(tasks);

      await Assert.That(outcomes.All(static ok => ok)).IsTrue();
   }
}
