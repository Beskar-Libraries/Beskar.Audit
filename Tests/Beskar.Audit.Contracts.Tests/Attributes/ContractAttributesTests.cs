using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Contracts.Tests.Attributes;

public sealed class ContractAttributesTests
{
   [Test]
   public async Task AuditEventAndDiffAttributesPreserveConfiguredMetadata()
   {
      var eventAttr = new AuditEventAttribute("guild.member.added")
      {
         Version = 3,
         Category = "guild",
         Severity = AuditSeverity.Notice,
         Template = "{ActorId} added {MemberId}",
         ScopeType = "guild",
         DefaultLanguage = "en"
      };

      var diffAttr = new AuditDiffAttribute("guild.settings.updated")
      {
         Version = 2,
         Category = "settings",
         Severity = AuditSeverity.Warning,
         ScopeType = "guild"
      };

      await Assert.That(eventAttr.Code).IsEqualTo("guild.member.added");
      await Assert.That(eventAttr.Version).IsEqualTo(3);
      await Assert.That(eventAttr.Category).IsEqualTo("guild");
      await Assert.That(eventAttr.Severity).IsEqualTo(AuditSeverity.Notice);
      await Assert.That(eventAttr.Template).IsEqualTo("{ActorId} added {MemberId}");
      await Assert.That(eventAttr.ScopeType).IsEqualTo("guild");
      await Assert.That(eventAttr.DefaultLanguage).IsEqualTo("en");

      await Assert.That(diffAttr.Code).IsEqualTo("guild.settings.updated");
      await Assert.That(diffAttr.Version).IsEqualTo(2);
      await Assert.That(diffAttr.Category).IsEqualTo("settings");
      await Assert.That(diffAttr.Severity).IsEqualTo(AuditSeverity.Warning);
      await Assert.That(diffAttr.ScopeType).IsEqualTo("guild");
   }

   [Test]
   public async Task MemberAndLocalizationAttributesStoreExpectedValues()
   {
      var scopeAttr = new AuditScopeAttribute("guild");
      var entityAttr = new AuditEntityAttribute("user");
      var redactAttr = new AuditRedactAttribute(AuditRedactionMode.Email) { Mask = "[MASK]" };
      var propNameAttr = new AuditPropertyNameAttribute("user_id");
      var templateAttr = new AuditTemplateAttribute("de", "{ActorId} hat {TargetId} entfernt");
      var asmTemplateAttr = new AuditEventTemplateAttribute(typeof(ContractAttributesTests), "fr", "Texte");
      var supportedLangsAttr = new AuditSupportedLanguagesAttribute("en", "de")
      {
         DefaultLanguage = "de",
         Strict = true
      };

      await Assert.That(scopeAttr.ScopeType).IsEqualTo("guild");
      await Assert.That(new AuditScopeAttribute().ScopeType).IsNull();
      await Assert.That(entityAttr.EntityType).IsEqualTo("user");
      await Assert.That(redactAttr.Mode).IsEqualTo(AuditRedactionMode.Email);
      await Assert.That(redactAttr.Mask).IsEqualTo("[MASK]");
      await Assert.That(propNameAttr.Name).IsEqualTo("user_id");
      await Assert.That(templateAttr.Language).IsEqualTo("de");
      await Assert.That(templateAttr.Template).IsEqualTo("{ActorId} hat {TargetId} entfernt");
      await Assert.That(asmTemplateAttr.EventType).IsEqualTo(typeof(ContractAttributesTests));
      await Assert.That(asmTemplateAttr.Language).IsEqualTo("fr");
      await Assert.That(asmTemplateAttr.Template).IsEqualTo("Texte");
      await Assert.That(supportedLangsAttr.Languages).IsEquivalentTo(["en", "de"]);
      await Assert.That(supportedLangsAttr.DefaultLanguage).IsEqualTo("de");
      await Assert.That(supportedLangsAttr.Strict).IsTrue();

      await Assert.That(new AuditActorAttribute()).IsNotNull();
      await Assert.That(new AuditTargetAttribute()).IsNotNull();
      await Assert.That(new AuditSubjectAttribute()).IsNotNull();
      await Assert.That(new AuditHashAttribute()).IsNotNull();
      await Assert.That(new AuditPersonalDataAttribute()).IsNotNull();
      await Assert.That(new AuditAllowPlaintextAttribute()).IsNotNull();
      await Assert.That(new AuditIgnoreAttribute()).IsNotNull();
   }
}
