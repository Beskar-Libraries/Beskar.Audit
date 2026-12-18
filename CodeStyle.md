# C# Code Style & Architecture Guidelines

This document defines the mandatory coding style, performance, and architecture guidelines for the `Beskar.Audit` repository.

## File & Type Organization
* **Strictly One Type Per File**: Never declare more than one top-level type (`class`, `struct`, `record`, `record struct`, `interface`, `enum`, or `delegate`) in a single `.cs` file. Small spec models, records, attributes, exceptions, and enums must each reside in their own dedicated file.
* **File Naming**: Every `.cs` file must match the name of the type it declares. Partial types split by responsibility must use `<TypeName>.<Responsibility>.cs`.
* **File-Scoped Namespaces & Clean `using` Directives**: Always use file-scoped namespaces (for example, `namespace Beskar.Audit.Core;`). Never inline long namespace prefixes on type names (such as `Microsoft.EntityFrameworkCore.Metadata.Builders.EntityTypeBuilder<T>`); import namespaces with `using` directives instead.

## Indentation & Spacing
* **3-Space Indentation**: Always use exactly **3 spaces** for indentation across C# files and generated source output. Never use tabs or 4 spaces.
* **Line Endings**: Use LF (`\n`), UTF-8 without BOM, no trailing whitespace, and a final trailing newline (as enforced by `.editorconfig`).
* **Clean Vertical Spacing & Logical Blocks (No Code Blobs)**: Give code clean visual breathing room by separating distinct conceptual sections with a single blank line — never stack unrelated operations into a dense wall of code:
   * **General Methods**: Separate guard/validation checks, setup/arrange, distinct processing phases, control-flow blocks (`if`/`for`/`foreach`/`switch`/`try`), cleanup, and `return` statements with a single blank line.
   * **Fluent & Declarative Builders**: In EF Core `IEntityTypeConfiguration<T>`, DI registrations, and builder chains, separate each distinct concern with a blank line (for example: table mapping, primary key, property configurations — grouped logically when lengthy — relationships/concurrency, and indexes).
   * **Consistent Rhythm**: Use a single blank line between groups (never multiple consecutive blank lines) and avoid leading/trailing blank lines directly inside `{` or `}`.

## Code Clarity & C# Language Features
* **Precise & Self-Explaining**: Code must be expressive, readable, and clean. Type, method, and variable names should clearly state their intent.
* **Sharp XML Comments**: Document public APIs with sharp, concise, focused XML comments. Avoid verbose boilerplate descriptions.
* **Implicit Typing (`var`)**: Prefer `var` for local variable declarations whenever the type is clear.
* **Explicit `public` in Interfaces**: Always write an explicit `public` access modifier on every interface member (methods, properties, indexers, events, and `static abstract` members).
* **Extension Blocks (`extension(...)`)**: Always declare extension methods and properties using C# 14 `extension(...)` blocks rather than legacy `this T` extension method parameters.
* **Explicit Culture / `IFormatProvider`**: Always pass `CultureInfo.InvariantCulture` (or an explicit `IFormatProvider`) to `Parse`, `TryParse`, `ToString`, `TryFormat`, and formatting APIs whenever an overload accepts one; never pass `null` or depend on ambient thread culture.
* **Collection Expressions**: Prefer C# collection expressions (`[1, 2, 3]`, `[]`) over array creation expressions (`new int[] { 1, 2, 3 }`, `new[] { 1, 2, 3 }`, or `Array.Empty<T>()`).
   * *Incorrect*: `var values = new int[] { 1, 2, 3 };`
   * *Correct*: `int[] values = [1, 2, 3];`
* **Security First**: In cryptographic, signing, hashing, and redaction paths, use constant-time comparisons (`CryptographicOperations.FixedTimeEquals`), clear sensitive buffers when feasible, and fail closed.

## Performance & Span-First Design
* **Prefer Span-Based Operations**: Default to `Span<T>`, `ReadOnlySpan<T>`, `Memory<T>`, `ReadOnlyMemory<T>`, and `IBufferWriter<T>` for parsing, formatting, serialization, hashing, and encoding paths instead of allocating intermediate strings or arrays.
* **Stack & Pooled Memory**: Use `stackalloc` for small bounded scratch buffers and pooled/rented buffers for larger or variable-sized data, always disposing buffer owners deterministically.
* **Zero Reflection & NativeAOT Ready**: Keep library and hot paths reflection-free, trim-safe, and low-allocation. Avoid LINQ, boxing, and closure captures in hot execution paths.

## Beskar.Memory & Ecosystem Usage
* **Use `Beskar.Memory` for Low-Level Primitives**: Prefer `Beskar.Memory` building blocks instead of re-implementing low-level infrastructure:
   * **Buffers, Owners & Writers**: `BufferWriter<T>`, `ByteReader`, `ByteWriter`, `SpanOwner<T>`, `MemoryOwner<T>`, `CircularBuffer<T>`, `CircularBufferSlim<T>`, `CodeTextWriter`, `TextWriterIndentSlim`.
   * **Pooling & Concurrency**: `ObjectPool<T>`, `DisposableObjectPool<T>`, `AsyncDisposableObjectPool<T>`, `WorkPool`.
   * **Collections, Bitwise, Results & Timing**: `SequenceArray<T>`, `PackedBools8/16/32/64`, `Flags128/256`, `Result<TSuccess, TError>`, `VoidResult<TError>`, `StackTimer`, `AsyncTimer`, and span endian read/write extensions.
* **Use `Beskar.Memory` Source Generators When Applicable**:
   * **`Beskar.Memory.Code.EnumGenerator`** (`[FastEnum]`): Use for zero-allocation enum names, display names, validation, and parsing (`ToFastString`, `ToFastDisplayName`, `IsFastDefined`, `TryFastParseExact`, `TryFastParseCase`).
   * **`Beskar.Memory.Code.TypeIdGenerator`** (`[TypeSafeId]`): Use for strongly-typed domain identifiers (`ITypeSafeIdentifier<T>`, `ISpanParsable`, and reflection-free JSON converters).
   * Leverage other `Beskar.Memory.Code.*` generators and `Beskar.Memory.Serialization` whenever they cleanly eliminate boilerplate or reflection.
* **Isolate Internal-Only Source Generators from NuGet Consumers**:
   * Never leak build-only source generator analyzers to downstream NuGet consumers (so consumers in Visual Studio are never impacted by internal generator TFMs or unwanted analyzer execution).
   * Always reference internal-only generator packages (such as `Beskar.Memory.Code.EnumGenerator` and `Beskar.Memory.Code.TypeIdGenerator`) normally with `PrivateAssets="analyzers"` so the analyzer is ignored for consumers while using the real package attributes directly — never duplicate package attributes internally or risk `CS0433` collisions.

## Custom Roslyn Source Generators
* **Target `netstandard2.0` with `PolySharp` and a Dedicated `netstandard2.0` Helper Layer**:
   * All custom Roslyn incremental source generators must target `netstandard2.0` with `<LangVersion>preview</LangVersion>`, `<EnforceExtendedAnalyzerRules>true</EnforceExtendedAnalyzerRules>`, `<AllowUnsafeBlocks>true</AllowUnsafeBlocks>`, and **`PolySharp`** (`PrivateAssets="all"` and `<PolySharpUsePublicAccessibilityForGeneratedTypes>true</PolySharpUsePublicAccessibilityForGeneratedTypes>`) so modern C# features (`required`, `init`, `record`, `Index`/`Range`, nullable attributes, etc.) are available cleanly on `netstandard2.0` without hand-written polyfills.
   * Because `Beskar.Memory.Code` targets modern .NET, custom generators in this repository must use a dedicated `netstandard2.0` adaptation of `Beskar.Memory.Code` / `Beskar.Memory` generator primitives (inlined/linked into the generator project so the analyzer assembly remains self-contained):
      * Stack-first rendering: `CodeTextWriter` (with `stackalloc char[512]` and `stackalloc char[128]`, disposed in `finally`), `TextWriterIndentSlim`, `BufferWriter<T>`, `SpanOwner<T>`, `MemoryOwner<T>`, `CodeRenderer`, and `CodeWriterExtensions` (`WriteEnableNullable`, `WriteAutoGeneratedOpen`/`Close`, `WriteUsing`, `WriteNamespace`).
      * Diagnostics & incremental pipeline models: `MaybeSpec<T>`, `DiagnosticSpec`, `DiagnosticBuilder<T>`, `SourceProductionContextExtensions.DispatchDiagnostics`, and value-equatable `SequenceArray<T>`.
   * Never store Roslyn `ISymbol`, `SyntaxNode`, `Compilation`, or mutable/reference-compared arrays in incremental pipeline specs; always project into immutable, value-equatable specs so Roslyn incremental caching stays intact.
* **Clean Partial-File & Folder Splitting (Modeled on `Beskar.Memory.Code.EnumGenerator.Generator`)**:
   * `<Name>Generator.cs` — `[Generator] public sealed partial class <Name>Generator : IIncrementalGenerator` declaring `GeneratorName`, `GeneratorVersion`, `Initialize` pipeline wiring, and `RegisterPostInitializationOutput`.
   * `<Name>Generator.Attributes.cs` — attribute metadata name constants and allocation-free attribute/namespace matching helpers.
   * `<Name>Generator.Transform.cs` — semantic `Transform(...)` methods returning `MaybeSpec<TSpec>`, honoring `CancellationToken`, and accumulating errors through `DiagnosticBuilder<TSpec>`.
   * `<Name>Generator.Diagnostics.cs` — `DiagnosticDescriptor` rule definitions and diagnostic lookup dictionary.
   * `<Name>Generator.Render.cs` — `Render(...)` entry point dispatching diagnostics, guarding `maybeSpec.HasValue`, and invoking dedicated renderer classes.
   * `Models/` — immutable, value-equatable spec types (`readonly record struct` or `record`), strictly **one type per file**.
   * `Rendering/` — dedicated `CodeRenderer` subclasses (**one renderer per file**), decomposed into focused private `Write*` methods operating on `ref CodeTextWriter`.

## Testing Guidelines
* **Framework**: Use `TUnit` on `Microsoft.Testing.Platform`.
* **Deterministic Tests**: Always keep tests 100% deterministic — use injected `TimeProvider` / fake clocks, seeded randomness, explicit flush/synchronization signals, and isolated temp paths rather than wall-clock sleeps or flaky timing assumptions.
* **Test Naming without Underscores**: Test method names must **not** contain underscores (`_`). Use PascalCase to describe the scenario and expected behavior.
   * *Incorrect*: `Empty_ReturnsDefaultState`
   * *Correct*: `EmptyReturnsDefaultState`
* **Zero Comments in Tests**: Test files must not contain any inline, block, or XML comments. Test code must be completely self-explanatory.
