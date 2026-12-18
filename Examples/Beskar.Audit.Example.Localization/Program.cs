using System.Globalization;
using System.Text;
using Beskar.Audit.Context;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Example.Localization.Events;
using Beskar.Audit.Example.Localization.Hydration;
using Beskar.Audit.Export;
using Beskar.Audit.Generated;
using Beskar.Audit.Hydration;
using Beskar.Audit.Sinks.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;

Console.OutputEncoding = Encoding.UTF8;

var services = new ServiceCollection();

services.AddBeskarAudit(options => options.DefaultLanguage = "en")
   .AddInMemorySink(registerAsReader: true)
   .UseCryptoShredding()
   .AddEntityResolver(new AccountDirectoryResolver(), [.. AuditEventCatalog.CreateEntityExtractors()]);

await using var provider = services.BuildServiceProvider();

var recorder = provider.GetRequiredService<IAuditRecorder>();
var reader = provider.GetRequiredService<IAuditReader>();
var hydratedReader = provider.GetRequiredService<IAuditHydratedReader>();
var redactor = provider.GetRequiredService<IAuditRedactor>();
var protector = provider.GetRequiredService<IAuditPersonalDataProtector>();
var keyStore = provider.GetRequiredService<IAuditSubjectKeyStore>();

Console.WriteLine("=== 1. Compile-Time Translation Coverage Report (Strict = true) ===");

foreach (var coverage in AuditEventCatalog.GetTranslationCoverage())
{
   Console.WriteLine(string.Create(
      CultureInfo.InvariantCulture,
      $"  [{coverage.Language,-5}] {coverage.TranslatedEvents}/{coverage.TotalEvents} events translated ({coverage.CoveragePercent:F0}%) | complete={coverage.IsComplete}"));
}

Console.WriteLine();
Console.WriteLine("=== 2. Record Once, Render Stored Record in Any Language ===");

var refundRecord = await recorder.ForStore("eu-shop").OrderRefundedAsync(
   actorId: "u-agent",
   customerId: "u-customer",
   orderId: "ORD-7741",
   amount: 149.90m,
   currency: "EUR",
   customerEmail: "luke@rebellion.example",
   cardNumber: "4111-1111-1111-9042");

AuditRecord promoteRecord;

using (AuditAmbientContext.Push(language: "fr"))
{
   promoteRecord = await recorder.ForStore("eu-shop").RolePromotedAsync(
      actorId: "u-lead",
      memberId: "u-agent",
      newRole: "BillingManager");
}

Console.WriteLine($"  Stored default message (en):   {refundRecord.Message}");
Console.WriteLine($"  Ambient write-time (fr):       {promoteRecord.Message}");
Console.WriteLine($"  Re-rendered (de):              {AuditEventCatalog.FormatRecord(refundRecord, "de", redactor)}");
Console.WriteLine($"  Re-rendered (fr partial file): {AuditEventCatalog.FormatRecord(refundRecord, "fr", redactor)}");
Console.WriteLine($"  Re-rendered (ja lang pack):    {AuditEventCatalog.FormatRecord(refundRecord, "ja", redactor)}");

Console.WriteLine();
Console.WriteLine("=== 3. BCP-47 Regional Dialects & HTTP Accept-Language Negotiation ===");

Console.WriteLine($"  de-AT override (refund):       {AuditEventCatalog.FormatRecord(refundRecord, "de-AT", redactor)}");
Console.WriteLine($"  de-AT fallback -> de (role):   {AuditEventCatalog.FormatRecord(promoteRecord, "de-AT", redactor)}");
Console.WriteLine($"  de-CH fallback -> de (refund): {AuditEventCatalog.FormatRecord(refundRecord, CultureInfo.GetCultureInfo("de-CH"), redactor)}");
Console.WriteLine($"  zh-TW fallback -> en (role):   {AuditEventCatalog.FormatRecord(promoteRecord, "zh-Hant-TW", redactor)}");

var acceptFrench = AuditEventCatalog.FormatRecordForAcceptLanguage(
   refundRecord,
   "es-MX, fr-CA;q=0.9, en;q=0.5",
   redactor);

var acceptJapanese = AuditEventCatalog.FormatRecordForAcceptLanguage(
   promoteRecord,
   "pt-BR;q=0.8, ja-JP;q=0.95",
   redactor);

Console.WriteLine($"  Accept-Language (fr-CA q=0.9): {acceptFrench}");
Console.WriteLine($"  Accept-Language (ja-JP q=.95): {acceptJapanese}");

Console.WriteLine();
Console.WriteLine("=== 4. Privacy-Aware Localization (Masked -> Authorized Reveal -> GDPR Shredded) ===");

Console.WriteLine($"  Support viewer (de, masked):   {AuditEventCatalog.FormatRecord(refundRecord, "de", redactor)}");
Console.WriteLine($"  Compliance (de, PII revealed): {AuditEventCatalog.FormatRecord(refundRecord, "de", redactor, protector)}");
Console.WriteLine($"  Compliance (ja, PII revealed): {AuditEventCatalog.FormatRecord(refundRecord, "ja", redactor, protector)}");

keyStore.ShredSubject("u-customer");

Console.WriteLine($"  After GDPR shred (de):         {AuditEventCatalog.FormatRecord(refundRecord, "de", redactor, protector)}");
Console.WriteLine($"  After GDPR shred (ja):         {AuditEventCatalog.FormatRecord(refundRecord, "ja", redactor, protector)}");

Console.WriteLine();
Console.WriteLine("=== 5. Localized + Zero-N+1 Hydrated UI Feed ===");

var hydratedPage = await hydratedReader.QueryHydratedPageAsync(new AuditQuery
{
   ScopeType = "store",
   ScopeId = "eu-shop",
   SortDirection = AuditSortDirection.Ascending
});

foreach (var item in hydratedPage.Items)
{
   var germanUi = hydratedPage.FormatMessageWithDisplayNames(
      item,
      record => AuditEventCatalog.FormatRecord(record, "de", redactor));

   var japaneseUi = hydratedPage.FormatMessageWithDisplayNames(
      item,
      record => AuditEventCatalog.FormatRecord(record, "ja", redactor));

   Console.WriteLine($"  [de UI] {germanUi}");
   Console.WriteLine($"  [ja UI] {japaneseUi}");
}

Console.WriteLine();
Console.WriteLine("=== 6. Runtime External Template Override (CMS / .resx) & Localized CSV Export ===");

var externalTemplates = new Dictionary<string, string>(StringComparer.Ordinal)
{
   [OrderRefundedEvent.EventCode] = "[ES-CMS] {actorId} reembolsó el pedido {orderId} ({amount} {currency}) a {customerId}",
   [RolePromotedEvent.EventCode] = "[ES-CMS] {actorId} ascendió a {memberId} a {newRole}"
};

Console.WriteLine($"  Runtime ES override: {AuditEventCatalog.FormatRecordLocalized(refundRecord, code => externalTemplates.GetValueOrDefault(code))}");
Console.WriteLine($"  Runtime ES override: {AuditEventCatalog.FormatRecordLocalized(promoteRecord, code => externalTemplates.GetValueOrDefault(code))}");

using var csvStream = new MemoryStream();
await AuditExporter.ExportAsync(
   reader.QueryAsync(new AuditQuery { SortDirection = AuditSortDirection.Ascending }),
   csvStream,
   new AuditExportOptions
   {
      Format = AuditExportFormat.Csv,
      MessageFormatter = record => AuditEventCatalog.FormatRecord(record, "de", redactor)
   });

var csvLines = Encoding.UTF8.GetString(csvStream.ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
Console.WriteLine($"  Exported {(csvLines.Length - 1).ToString(CultureInfo.InvariantCulture)} localized German CSV row(s). Sample row:");
Console.WriteLine($"  {csvLines[1]}");
