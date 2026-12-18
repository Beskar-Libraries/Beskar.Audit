using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Example.TamperForensics.Events;
using Beskar.Audit.Export;
using Beskar.Audit.Generated;
using Beskar.Audit.Integrity;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Files;

var logDir = Path.Combine(Path.GetTempPath(), "beskar-forensics-example-" + Guid.NewGuid().ToString("N"));

try
{
   var hasher = Sha256AuditHasher.Instance;
   var vaultScope = new AuditScopeKey("vault", "treasury-eu");

   using var signingKey = new EcdsaAuditCheckpointSigner("treasury-es256-2026");
   var publicKeyPem = signingKey.ExportPublicKeyPem();

   Console.WriteLine("=== 1. Writing Tamper-Evident Rotating NDJSON Audit Segments ===");

   AuditRecord lastWritten;
   IReadOnlyList<string> segmentFiles;

   await using (var fileSink = new FileAuditSink(
      new FileAuditSinkOptions
      {
         DirectoryPath = logDir,
         FilePrefix = "treasury",
         MaxFileSizeBytes = 750,
         FlushImmediately = true
      },
      hasher))
   {
      var recorder = new AuditRecorder(
         fileSink,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.InRecorder },
         hasher: hasher,
         hashStateStore: new InMemoryAuditHashStateStore());

      await recorder.ForVault("treasury-eu").WithdrawalAsync("u-cfo", 1000.00m, "EUR", "Vendor invoice #101");
      await recorder.ForVault("treasury-eu").WithdrawalAsync("u-cfo", 250.50m, "EUR", "Cloud hosting");
      await recorder.ForVault("treasury-eu").WithdrawalAsync("u-treasurer", 500.00m, "EUR", "Payroll adjustment");
      await recorder.ForVault("treasury-eu").WithdrawalAsync("=CMD('calc')", 75.00m, "EUR", "+SUM(A1:A5) injection test");
      lastWritten = await recorder.ForVault("treasury-eu").WithdrawalAsync("u-cfo", 420.00m, "EUR", "Hardware reserve");

      segmentFiles = fileSink.GetLogFiles();
   }

   var checkpoint = AuditChainVerifier.CreateCheckpoint(
      vaultScope,
      lastWritten.ScopeSequence,
      lastWritten.Hash,
      signingKey,
      hasher);

   Console.WriteLine($"  Wrote 5 chained treasury records across {segmentFiles.Count.ToString(CultureInfo.InvariantCulture)} rotated NDJSON segment file(s).");
   Console.WriteLine($"  Exported offline public-key PEM ({publicKeyPem.Length.ToString(CultureInfo.InvariantCulture)} chars) & signed checkpoint at seq={checkpoint.UpToSequence.Value.ToString(CultureInfo.InvariantCulture)}.");

   Console.WriteLine();
   Console.WriteLine("=== 2. Offline Auditor Verification (Public Key Only, No Private Key) ===");

   using var offlineVerifier = EcdsaAuditCheckpointSigner.FromPublicKeyPem(publicKeyPem, "treasury-es256-2026");

   await using (var auditReader = new FileAuditSink(logDir, filePrefix: "treasury", hasher: hasher))
   {
      var cleanProof = await AuditChainVerifier.VerifyAsync(
         auditReader.QueryAsync(new AuditQuery { ScopeType = "vault", ScopeId = "treasury-eu", SortDirection = AuditSortDirection.Ascending, Limit = 0 }),
         checkpoint,
         offlineVerifier,
         hasher);

      Console.WriteLine($"  Before attack: valid={cleanProof.IsValid}, verifiedCount={cleanProof.VerifiedCount.ToString(CultureInfo.InvariantCulture)}, headHash={cleanProof.HeadHash.Value[..16]}...");
   }

   Console.WriteLine();
   Console.WriteLine("=== 3. Simulating Insider 1-Cent Disk Tampering (500.00 -> 500.01) ===");

   string? tamperedFile = null;

   foreach (var file in segmentFiles)
   {
      var content = await File.ReadAllTextAsync(file, Encoding.UTF8);

      var index = content.IndexOf("500.00", StringComparison.Ordinal);

      if (index >= 0)
      {
         var modified = string.Concat(content.AsSpan(0, index), "500.01", content.AsSpan(index + 6));
         await File.WriteAllTextAsync(file, modified, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
         tamperedFile = Path.GetFileName(file);
         break;
      }
   }

   Console.WriteLine($"  Attacker secretly altered 1 digit inside '{tamperedFile}'.");

   await using (var forensicReader = new FileAuditSink(logDir, filePrefix: "treasury", hasher: hasher))
   {
      var forensicResult = await AuditChainVerifier.VerifyAsync(
         forensicReader.QueryAsync(new AuditQuery { ScopeType = "vault", ScopeId = "treasury-eu", SortDirection = AuditSortDirection.Ascending, Limit = 0 }),
         checkpoint,
         offlineVerifier,
         hasher);

      Console.WriteLine($"  Forensic check: valid={forensicResult.IsValid}");
      Console.WriteLine($"  Failure reason: {forensicResult.FailureReason}");
      Console.WriteLine($"  Pinpointed record: {forensicResult.FirstInvalidRecordId} (verified up to seq={forensicResult.LastVerifiedSequence.Value.ToString(CultureInfo.InvariantCulture)})");
      Console.WriteLine($"  Diagnostic: {forensicResult.FailureDetail}");

      Console.WriteLine();
      Console.WriteLine("=== 4. Formula-Safe Compliance CSV Export (Spreadsheet Injection Neutralized) ===");

      using var csvStream = new MemoryStream();
      await AuditExporter.ExportAsync(
         forensicReader.QueryAsync(new AuditQuery { ActorId = "=CMD('calc')" }),
         csvStream,
         new AuditExportOptions
         {
            Format = AuditExportFormat.Csv,
            NeutralizeCsvFormulaInjection = true
         });

      var csvLines = Encoding.UTF8.GetString(csvStream.ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
      Console.WriteLine($"  Sanitized CSV row: {csvLines[1]}");
   }
}
finally
{
   if (Directory.Exists(logDir))
   {
      Directory.Delete(logDir, recursive: true);
   }
}
