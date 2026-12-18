using System.Collections.Immutable;
using Beskar.Audit.Generator.Helpers.Diagnostics;
using Beskar.Audit.Generator.Models;
using Beskar.Audit.Generator.Rendering;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator;

public sealed partial class AuditGenerator
{
   private static void RenderEvent(
      SourceProductionContext context,
      AuditAssemblyLocalizationSpec localization,
      MaybeSpec<AuditEventSpec> maybeSpec)
   {
      context.DispatchDiagnostics(Diagnostics, maybeSpec);

      if (!maybeSpec.HasValue)
      {
         return;
      }

      context.CancellationToken.ThrowIfCancellationRequested();

      var spec = maybeSpec.Value;

      ReportLocalizationDiagnostics(context, spec, localization);

      var renderer = new AuditEventRenderer(context)
      {
         Spec = spec,
         Localization = localization,
         GeneratorName = GeneratorName,
         GeneratorVersion = GeneratorVersion
      };

      renderer.Render($"{spec.Header.HintName}.AuditEvent.g.cs");
   }

   private static void RenderAssemblyOutputs(
      SourceProductionContext context,
      AuditAssemblyLocalizationSpec localization,
      ImmutableArray<MaybeSpec<AuditEventSpec>> maybeSpecs)
   {
      context.CancellationToken.ThrowIfCancellationRequested();

      var validEvents = new List<AuditEventSpec>(maybeSpecs.Length);
      var seenCodes = new Dictionary<string, string>(StringComparer.Ordinal);

      for (var i = 0; i < maybeSpecs.Length; i++)
      {
         var maybeSpec = maybeSpecs[i];

         if (!maybeSpec.HasValue)
         {
            continue;
         }

         var ev = maybeSpec.Value;

         if (seenCodes.TryGetValue(ev.Code, out var firstTypeName))
         {
            var location = ev.TypeLocation?.ToLocation() ?? Location.None;
            context.ReportDiagnostic(Diagnostic.Create(DuplicateEventCodeRule, location, ev.Code, firstTypeName));
            continue;
         }

         seenCodes[ev.Code] = ev.Header.SelfTypeName;
         validEvents.Add(ev);
      }

      if (validEvents.Count == 0)
      {
         return;
      }

      var catalogRenderer = new AuditEventCatalogRenderer(context)
      {
         Events = validEvents,
         Localization = localization,
         GeneratorName = GeneratorName,
         GeneratorVersion = GeneratorVersion
      };

      catalogRenderer.Render("Beskar.Audit.EventCatalog.g.cs");

      if (HasAnyPositionalPublicEvent(validEvents))
      {
         var extensionsRenderer = new AuditRecorderExtensionsRenderer(context)
         {
            Events = validEvents,
            GeneratorName = GeneratorName,
            GeneratorVersion = GeneratorVersion
         };

         extensionsRenderer.Render("Beskar.Audit.RecorderExtensions.g.cs");
      }
   }

   private static void RenderDiff(
      SourceProductionContext context,
      MaybeSpec<AuditDiffSpec> maybeSpec)
   {
      context.DispatchDiagnostics(Diagnostics, maybeSpec);

      if (!maybeSpec.HasValue)
      {
         return;
      }

      context.CancellationToken.ThrowIfCancellationRequested();

      var spec = maybeSpec.Value;

      var renderer = new AuditDiffRenderer(context)
      {
         Spec = spec,
         GeneratorName = GeneratorName,
         GeneratorVersion = GeneratorVersion
      };

      renderer.Render($"{spec.Header.HintName}.AuditDiff.g.cs");
   }

   private static void ReportLocalizationDiagnostics(
      SourceProductionContext context,
      AuditEventSpec spec,
      AuditAssemblyLocalizationSpec localization)
   {
      var validProperties = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      var props = spec.Properties.Array;

      for (var i = 0; i < props.Length; i++)
      {
         if (!props[i].IsIgnored)
         {
            validProperties.Add(props[i].Name);
         }
      }

      var eventDefaultLanguage = !string.IsNullOrEmpty(spec.DefaultLanguage)
         ? spec.DefaultLanguage!
         : localization.DefaultLanguage;

      var typeLocation = spec.TypeLocation?.ToLocation() ?? Location.None;
      var seenLanguages = new HashSet<string>(StringComparer.Ordinal);
      var allTemplates = new List<(string Language, string Template, Location Location)>();

      if (!string.IsNullOrEmpty(spec.Template))
      {
         seenLanguages.Add(eventDefaultLanguage);
         allTemplates.Add((eventDefaultLanguage, spec.Template!, typeLocation));
      }

      var typeTemplates = spec.TypeTemplates.Array;

      for (var i = 0; i < typeTemplates.Length; i++)
      {
         var item = typeTemplates[i];
         var loc = item.Location?.ToLocation() ?? typeLocation;

         if (!seenLanguages.Add(item.Language))
         {
            context.ReportDiagnostic(Diagnostic.Create(
               DuplicateAuditTemplateLanguageRule,
               loc,
               spec.Header.SelfTypeName,
               item.Language));
         }

         allTemplates.Add((item.Language, item.Template, loc));
      }

      var assemblyTemplates = localization.AssemblyTemplates.Array;

      for (var i = 0; i < assemblyTemplates.Length; i++)
      {
         var item = assemblyTemplates[i];

         if (!string.Equals(item.EventFullTypeName, spec.FullTypeName, StringComparison.Ordinal))
         {
            continue;
         }

         var loc = item.Location?.ToLocation() ?? typeLocation;

         if (!seenLanguages.Add(item.Language))
         {
            context.ReportDiagnostic(Diagnostic.Create(
               DuplicateAuditTemplateLanguageRule,
               loc,
               spec.Header.SelfTypeName,
               item.Language));
         }

         allTemplates.Add((item.Language, item.Template, loc));
      }

      for (var i = 0; i < allTemplates.Count; i++)
      {
         var (lang, template, loc) = allTemplates[i];
         ValidateTemplatePlaceholders(context, spec.Header.SelfTypeName, lang, template, loc, validProperties);
      }

      var declaredLanguages = localization.DeclaredLanguages.Array;

      if (declaredLanguages.Length > 0 && allTemplates.Count > 0)
      {
         var missingRule = localization.Strict
            ? MissingRequiredAuditTranslationRule
            : MissingAuditTranslationRule;

         for (var i = 0; i < declaredLanguages.Length; i++)
         {
            var requiredLanguage = declaredLanguages[i];

            if (!seenLanguages.Contains(requiredLanguage))
            {
               context.ReportDiagnostic(Diagnostic.Create(
                  missingRule,
                  typeLocation,
                  spec.Header.SelfTypeName,
                  spec.Code,
                  requiredLanguage));
            }
         }
      }
   }

   private static void ValidateTemplatePlaceholders(
      SourceProductionContext context,
      string typeName,
      string language,
      string template,
      Location location,
      HashSet<string> validProperties)
   {
      var index = 0;

      while (index < template.Length)
      {
         if (template[index] == '{')
         {
            if (index + 1 < template.Length && template[index + 1] == '{')
            {
               index += 2;
               continue;
            }

            var end = FindPlaceholderEnd(template, index + 1);

            if (end > index + 1)
            {
               var placeholder = template.Substring(index + 1, end - index - 1);

               if (!validProperties.Contains(placeholder))
               {
                  context.ReportDiagnostic(Diagnostic.Create(
                     UnknownTemplatePlaceholderRule,
                     location,
                     placeholder,
                     typeName,
                     language));
               }

               index = end + 1;
               continue;
            }
         }
         else if (template[index] == '}' && index + 1 < template.Length && template[index + 1] == '}')
         {
            index += 2;
            continue;
         }

         index++;
      }
   }

   private static int FindPlaceholderEnd(string template, int start)
   {
      if (start >= template.Length)
      {
         return -1;
      }

      var first = template[start];

      if (!(char.IsLetter(first) || first == '_'))
      {
         return -1;
      }

      var i = start + 1;

      while (i < template.Length)
      {
         var ch = template[i];

         if (ch == '}')
         {
            if (i + 1 < template.Length && template[i + 1] == '}')
            {
               return -1;
            }

            return i;
         }

         if (!(char.IsLetterOrDigit(ch) || ch == '_'))
         {
            return -1;
         }

         i++;
      }

      return -1;
   }

   private static bool HasAnyPositionalPublicEvent(List<AuditEventSpec> events)
   {
      for (var i = 0; i < events.Count; i++)
      {
         var ev = events[i];

         if (ev.HasPositionalConstructor && ev.ConstructorParameters.Length > 0 && ev.IsPubliclyAccessible)
         {
            return true;
         }
      }

      return false;
   }
}
