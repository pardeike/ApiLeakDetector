using Mono.Cecil;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiLeakDetector
{
    internal static class Program
    {
        // Cache the JsonSerializerOptions instance
        private static readonly JsonSerializerOptions CachedJsonOptions = new() { WriteIndented = true };

        private static int Main(string[] args)
        {
            var cfg = AnalyzerConfig.Parse(args);
            if (!cfg.IsValid(out var err))
            {
                Console.Error.WriteLine(err);
                PrintUsage();
                return 1;
            }

            try
            {
                var analyzer = new PublicApiAnalyzer(cfg);
                var result = analyzer.Run();

                if (cfg.Json)
                {
                    var json = JsonSerializer.Serialize(
                       result,
                       ApiLeakDetectorJsonContext.Default.AnalysisResult
                );
                    Console.WriteLine(json);
                }
                else
                {
                    PrintHuman(result, cfg);
                }

                return result.Findings.Count == 0 ? 0 : 2; // 0 = clean, 2 = leaks found
            }
            catch (BadImageFormatException ex)
            {
                Console.Error.WriteLine($"ERROR: {ex.Message}");
                return 1;
            }
            catch (FileNotFoundException ex)
            {
                Console.Error.WriteLine($"ERROR: {ex.Message}");
                return 1;
            }
            catch (Exception ex)
            {
                // Special handling for Mono.Cecil's AssemblyResolutionException
                if (ex.GetType().Name == "AssemblyResolutionException")
                {
                    // Try to extract the assembly name from the exception message
                    var message = ex.Message;
                    int startQuote = message.IndexOf('\'');
                    int endQuote = message.LastIndexOf('\'');
                    
                    if (startQuote >= 0 && endQuote > startQuote)
                    {
                        var assemblyName = message.Substring(startQuote, endQuote - startQuote + 1);
                        Console.Error.WriteLine($"ERROR: Failed to resolve assembly: {assemblyName}");
                    }
                    else
                    {
                        Console.Error.WriteLine($"ERROR: Failed to resolve assembly reference: {message}");
                    }
                }
                else
                {
                    Console.Error.WriteLine("ERROR: Unhandled exception.");
                    Console.Error.WriteLine(ex);
                }
                return 1;
            }
        }

        private static void PrintUsage()
        {
            Console.WriteLine(
					 @"
Usage:
  ApiLeakDetector <namespacePrefix> <assemblyPath> [options]

Options:
  --allow <prefix>          Add an allowed namespace prefix (repeatable). Default: System
  --public-only             Only consider public members (exclude protected).
  --no-attrs                Do not consider attributes in analysis (default: include).
  --json                    Output JSON instead of human-readable text.

Examples:
  ApiLeakDetector bin/Release/MyLib.dll MyCompany.MyProduct
  ApiLeakDetector MyLib.dll MyCompany --allow System --allow Microsoft --json
  ApiLeakDetector MyLib.dll MyCompany.MyNs --public-only --no-attrs
"
				);
        }

        private static void PrintHuman(AnalysisResult result, AnalyzerConfig cfg)
        {
            Console.WriteLine($"Assembly: {Path.GetFullPath(cfg.AssemblyPath)}");
            Console.WriteLine($"Namespace prefix: {cfg.NamespacePrefix}");
            Console.WriteLine($"Allowed prefixes: {string.Join(", ", cfg.AllowedPrefixes)}");
            Console.WriteLine($"Include protected: {!cfg.PublicOnly}");
            Console.WriteLine($"Include attributes: {cfg.IncludeAttributes}");
            Console.WriteLine();

            if (result.Findings.Count == 0)
            {
                Console.WriteLine(
                    "No external type references found in the selected public API. ✅"
                );
                return;
            }

            Console.WriteLine(
                $"Found {result.Findings.Count} external reference(s) in public API:"
            );
            Console.WriteLine();

            // Group by external type for readability
            var grouped = result
                .Findings.GroupBy(f => f.ExternalTypeFullName)
                .OrderBy(g => g.Key, StringComparer.Ordinal);

            foreach (var grp in grouped)
            {
                var externalType = grp.Key;
                var externalNs = grp.First().ExternalNamespace;
                Console.WriteLine($"[External] {externalType}  (ns: {externalNs})");

                foreach (var f in grp.OrderBy(f => f.RootType))
                {
                    Console.WriteLine($"  via {string.Join(" → ", f.Path)}");
                }

                Console.WriteLine();
            }
        }
    }

    internal sealed class AnalyzerConfig
    {
        public string AssemblyPath { get; set; } = "";
        public string NamespacePrefix { get; set; } = "";
        public List<string> AllowedPrefixes { get; } = [];
        public bool PublicOnly { get; set; }
        public bool IncludeAttributes { get; set; } = true;
        public bool Json { get; set; }

        public static AnalyzerConfig Parse(string[] args)
        {
            var cfg = new AnalyzerConfig();
            if (args.Length >= 2 && !args[0].StartsWith("--"))
                cfg = new AnalyzerConfig { NamespacePrefix = args[0], AssemblyPath = args[1] };

            // Defaults
            cfg.AllowedPrefixes.Add("System"); // covers System, System.*

            for (int i = 2; i < args.Length; i++)
            {
                var a = args[i];
                switch (a)
                {
                    case "--allow":
                        if (i + 1 < args.Length)
                        {
                            cfg.AllowedPrefixes.Add(args[++i]);
                        }
                        else
                        {
                            throw new ArgumentException("--allow requires a value");
                        }
                        break;
                    case "--public-only":
                        cfg.PublicOnly = true;
                        break;
                    case "--no-attrs":
                        cfg.IncludeAttributes = false;
                        break;
                    case "--json":
                        cfg.Json = true;
                        break;
                    default:
                        throw new ArgumentException($"Unknown argument: {a}");
                }
            }

            return cfg;
        }

        public bool IsValid(out string error)
        {
            if (string.IsNullOrWhiteSpace(AssemblyPath))
            {
                error = "Missing <assemblyPath>.";
                return false;
            }
            if (!File.Exists(AssemblyPath))
            {
                error = $"Assembly not found: {AssemblyPath}";
                return false;
            }
            if (string.IsNullOrWhiteSpace(NamespacePrefix))
            {
                error = "Missing <namespacePrefix>.";
                return false;
            }
            error = "";
            return true;
        }

        public bool IsAllowedNamespace(string ns)
        {
            if (string.IsNullOrEmpty(ns))
                return false;

            if (ns.StartsWith(NamespacePrefix, StringComparison.Ordinal))
                return true; // self

            foreach (var p in AllowedPrefixes)
            {
                if (ns.StartsWith(p, StringComparison.Ordinal))
                    return true;
            }

            return false;
        }
    }

    internal sealed class PublicApiAnalyzer(AnalyzerConfig cfg)
    {
        // Custom assembly resolver to handle reference resolution
        private class IgnoreFailureAssemblyResolver : IAssemblyResolver
        {
            private readonly DefaultAssemblyResolver _defaultResolver;

            public IgnoreFailureAssemblyResolver()
            {
                _defaultResolver = new DefaultAssemblyResolver();
            }

            public void AddSearchDirectory(string directory)
            {
                _defaultResolver.AddSearchDirectory(directory);
            }

            public void Dispose()
            {
                _defaultResolver.Dispose();
            }

            public AssemblyDefinition Resolve(AssemblyNameReference name)
            {
                try
                {
                    return _defaultResolver.Resolve(name);
                }
                catch
                {
                    // Return null if we can't resolve the assembly
                    return null;
                }
            }

            public AssemblyDefinition Resolve(AssemblyNameReference name, ReaderParameters parameters)
            {
                try
                {
                    return _defaultResolver.Resolve(name, parameters);
                }
                catch
                {
                    // Return null if we can't resolve the assembly
                    return null;
                }
            }
        }

        public AnalysisResult Run()
        {
            var findings = new List<Finding>();

            // Setup a resolver for handling assembly references
            var resolver = new IgnoreFailureAssemblyResolver();
            
            // Add additional search paths for resolving assemblies
            var assemblyDir = Path.GetDirectoryName(Path.GetFullPath(cfg.AssemblyPath));
            if (!string.IsNullOrEmpty(assemblyDir))
            {
                resolver.AddSearchDirectory(assemblyDir);
            }

            var readerParams = new ReaderParameters 
            { 
                ReadSymbols = false, 
                InMemory = true,
                AssemblyResolver = resolver,
                // Ignore resolution failures for references
                ApplyWindowsRuntimeProjections = false,
                ThrowIfSymbolsAreNotMatching = false
            };

            var asm = AssemblyDefinition.ReadAssembly(cfg.AssemblyPath, readerParams);

            var module = asm.MainModule;

            // Collect all relevant (visible) types in the namespace (including nested)
            var types = GetAllTypes(module)
                .Where(t => IsInNamespace(t, cfg.NamespacePrefix))
                .Where(t => IsTypeVisible(t, includeProtected: !cfg.PublicOnly))
                .ToList();

            var typeSet = new HashSet<TypeDefinition>(types);

            foreach (var type in types.OrderBy(t => EffectiveFullName(t), StringComparer.Ordinal))
            {
                var typeRoot = $"type {EffectiveFullName(type)}";
                var path = new List<string> { typeRoot };

                AnalyzeType(type, path, findings);
            }

            return new AnalysisResult { Findings = findings };
        }

        private static IEnumerable<TypeDefinition> GetAllTypes(ModuleDefinition module)
        {
            foreach (var t in module.Types)
            {
                foreach (var x in GetTypeAndNested(t))
                    yield return x;
            }

            static IEnumerable<TypeDefinition> GetTypeAndNested(TypeDefinition t)
            {
                yield return t;
                foreach (var n in t.NestedTypes)
                {
                    foreach (var x in GetTypeAndNested(n))
                        yield return x;
                }
            }
        }

        private static string EffectiveNamespace(TypeDefinition t)
        {
            // Nested types sometimes have empty Namespace; prefer declaring type's namespace when empty.
            if (!string.IsNullOrEmpty(t.Namespace))
                return t.Namespace;

            var dt = t.DeclaringType;
            while (dt != null)
            {
                if (!string.IsNullOrEmpty(dt.Namespace))
                    return dt.Namespace;
                dt = dt.DeclaringType;
            }
            return t.Namespace ?? "";
        }

        private static string EffectiveFullName(TypeDefinition t)
        {
            var ns = EffectiveNamespace(t);
            if (!string.IsNullOrEmpty(ns))
                return ns + "." + GetNestedName(t);
            return GetNestedName(t);

            static string GetNestedName(TypeDefinition td)
            {
                if (td.DeclaringType == null)
                    return td.Name;
                return GetNestedName(td.DeclaringType) + "+" + td.Name;
            }
        }

        private static bool IsInNamespace(TypeDefinition t, string nsPrefix)
        {
            var ns = EffectiveNamespace(t);
            return ns.StartsWith(nsPrefix, StringComparison.Ordinal);
        }

        private static bool IsTypeVisible(TypeDefinition t, bool includeProtected)
        {
            // Top-level
            if (t.IsPublic)
                return true;
            if (t.IsNotPublic)
            { /* internal */
            }

            // Nested variants
            if (t.IsNestedPublic)
                return true;
            if (includeProtected)
            {
                if (t.IsNestedFamily || t.IsNestedFamilyOrAssembly)
                    return true;
            }

            return false;
        }

        private void AnalyzeType(TypeDefinition type, List<string> path, List<Finding> findings)
        {
            try
            {
                // 1) Base type
                if (type.BaseType != null && type.BaseType.FullName != "System.Object")
                {
                    HandleTypeRef(
                        type.BaseType,
                        Extend(path, $"base : {FormatTypeRef(type.BaseType)}"),
                        type,
                        findings
                    );
                }

                // 2) Interfaces
                foreach (var i in type.Interfaces)
                {
                    var it = i.InterfaceType;
                    HandleTypeRef(it, Extend(path, $"implements {FormatTypeRef(it)}"), type, findings);
                }

                // 3) Generic parameter constraints
                if (type.HasGenericParameters)
                {
                    foreach (var gp in type.GenericParameters)
                    {
                        foreach (var c in gp.Constraints)
                        {
                            HandleTypeRef(
                                c.ConstraintType,
                                Extend(path, $"where {gp.Name} : {FormatTypeRef(c.ConstraintType)}"),
                                type,
                                findings
                            );
                        }
                    }
                }

                // 4) Fields
                foreach (var f in type.Fields)
                {
                    if (!IsMemberVisible(f, !cfg.PublicOnly))
                        continue;
                    HandleTypeRef(
                        f.FieldType,
                        Extend(path, $"field {FormatTypeRef(f.FieldType)} {f.Name}"),
                        type,
                        findings
                    );
                    if (cfg.IncludeAttributes)
                        HandleAttributes(
                            f.CustomAttributes,
                            Extend(path, $"field {f.Name} [attrs]"),
                            type,
                            findings
                        );
                }

                // 5) Methods
                foreach (var m in type.Methods)
                {
                    if (!IsMemberVisible(m, !cfg.PublicOnly))
                        continue;

                    HandleTypeRef(
                        m.ReturnType,
                        Extend(
                            path,
                            $"method {FormatMethodSig(m)} : return {FormatTypeRef(m.ReturnType)}"
                        ),
                        type,
                        findings
                    );

                    foreach (var p in m.Parameters)
                    {
                        HandleTypeRef(
                            p.ParameterType,
                            Extend(
                                path,
                                $"method {FormatMethodSig(m)} : param {p.Name} {FormatTypeRef(p.ParameterType)}"
                            ),
                            type,
                            findings
                        );
                    }

                    if (m.HasGenericParameters)
                    {
                        foreach (var gp in m.GenericParameters)
                        {
                            foreach (var c in gp.Constraints)
                            {
                                HandleTypeRef(
                                    c.ConstraintType,
                                    Extend(
                                        path,
                                        $"method {m.Name} where {gp.Name} : {FormatTypeRef(c.ConstraintType)}"
                                    ),
                                    type,
                                    findings
                                );
                            }
                        }
                    }

                    if (cfg.IncludeAttributes)
                    {
                        HandleAttributes(
                            m.CustomAttributes,
                            Extend(path, $"method {FormatMethodSig(m)} [attrs]"),
                            type,
                            findings
                        );
                        HandleAttributes(
                            m.MethodReturnType.CustomAttributes,
                            Extend(path, $"method {FormatMethodSig(m)} [return attrs]"),
                            type,
                            findings
                        );
                        foreach (var p in m.Parameters)
                        {
                            HandleAttributes(
                                p.CustomAttributes,
                                Extend(path, $"method {FormatMethodSig(m)} param {p.Name} [attrs]"),
                                type,
                                findings
                            );
                        }
                    }
                }

                // 6) Properties
                foreach (var p in type.Properties)
                {
                    if (!IsPropertyVisible(p, !cfg.PublicOnly))
                        continue;
                    HandleTypeRef(
                        p.PropertyType,
                        Extend(path, $"property {p.Name} : {FormatTypeRef(p.PropertyType)}"),
                        type,
                        findings
                    );
                    if (cfg.IncludeAttributes)
                        HandleAttributes(
                            p.CustomAttributes,
                            Extend(path, $"property {p.Name} [attrs]"),
                            type,
                            findings
                        );
                }

                // 7) Events
                foreach (var e in type.Events)
                {
                    if (!IsEventVisible(e, !cfg.PublicOnly))
                        continue;
                    HandleTypeRef(
                        e.EventType,
                        Extend(path, $"event {e.Name} : {FormatTypeRef(e.EventType)}"),
                        type,
                        findings
                    );
                    if (cfg.IncludeAttributes)
                        HandleAttributes(
                            e.CustomAttributes,
                            Extend(path, $"event {e.Name} [attrs]"),
                            type,
                            findings
                        );
                }

                // 8) Type-level attributes
                if (cfg.IncludeAttributes)
                    HandleAttributes(
                        type.CustomAttributes,
                        Extend(path, $"type {type.Name} [attrs]"),
                        type,
                        findings
                    );
            }
            catch (Exception)
            {
                // Ignore resolution failures during analysis
                // We'll still get useful data from what we can analyze
            }
        }

        private static bool IsMemberVisible(FieldDefinition f, bool includeProtected)
        {
            if (f.IsPublic)
                return true;
            if (includeProtected && (f.IsFamily || f.IsFamilyOrAssembly))
                return true;
            return false;
        }

        private static bool IsMemberVisible(MethodDefinition m, bool includeProtected)
        {
            if (m.IsPublic)
                return true;
            if (includeProtected && (m.IsFamily || m.IsFamilyOrAssembly))
                return true;
            return false;
        }

        private static bool IsPropertyVisible(PropertyDefinition p, bool includeProtected)
        {
            // A property is visible if any accessor is visible
            var g = p.GetMethod;
            var s = p.SetMethod;
            return (g != null && IsMemberVisible(g, includeProtected))
                || (s != null && IsMemberVisible(s, includeProtected));
        }

        private static bool IsEventVisible(EventDefinition e, bool includeProtected)
        {
            var add = e.AddMethod;
            var rem = e.RemoveMethod;
            return (add != null && IsMemberVisible(add, includeProtected))
                || (rem != null && IsMemberVisible(rem, includeProtected));
        }

        private void HandleAttributes(
            IEnumerable<CustomAttribute> attrs,
            List<string> path,
            TypeDefinition root,
            List<Finding> findings
        )
        {
            foreach (var a in attrs)
            {
                try
                {
                    // The attribute type itself
                    var at = a.AttributeType;
                    HandleTypeRef(at, Extend(path, $"attr {FormatTypeRef(at)}"), root, findings);

                    // and any typeof(T) used in arguments
                    foreach (var arg in a.ConstructorArguments)
                        WalkAttributeArgument(
                            arg,
                            Extend(path, $"attr {FormatTypeRef(at)} arg"),
                            root,
                            findings
                        );

                    foreach (var na in a.Fields)
                        WalkAttributeArgument(
                            na.Argument,
                            Extend(path, $"attr {FormatTypeRef(at)} field {na.Name}"),
                            root,
                            findings
                        );

                    foreach (var na in a.Properties)
                        WalkAttributeArgument(
                            na.Argument,
                            Extend(path, $"attr {FormatTypeRef(at)} prop {na.Name}"),
                            root,
                            findings
                        );
                }
                catch (Exception)
                {
                    // Ignore resolution failures for attributes
                }
            }
        }

        private void WalkAttributeArgument(
            CustomAttributeArgument arg,
            List<string> path,
            TypeDefinition root,
            List<Finding> findings
        )
        {
            try
            {
                if (arg.Value is TypeReference tr)
                {
                    HandleTypeRef(tr, path, root, findings);
                    return;
                }
                if (arg.Value is CustomAttributeArgument[] arr)
                {
                    foreach (var x in arr)
                        WalkAttributeArgument(x, path, root, findings);
                    return;
                }
                if (arg.Value is IList<CustomAttributeArgument> list)
                {
                    foreach (var x in list)
                        WalkAttributeArgument(x, path, root, findings);
                    return;
                }
                // other literals ignored
            }
            catch (Exception)
            {
                // Ignore failures in attribute argument processing
            }
        }

        private void HandleTypeRef(
            TypeReference tr,
            List<string> path,
            TypeDefinition root,
            List<Finding> findings
        )
        {
            if (tr == null)
                return;

            try
            {
                // We walk the TypeReference tree and evaluate all base references (element types, generic args, modifiers, etc.)
                Visit(tr);
            }
            catch (Exception)
            {
                // Ignore failures during type reference processing
            }

            void Visit(TypeReference t)
            {
                if (t == null)
                    return;

                if (t is GenericParameter)
                {
                    // generic parameter itself isn't an external type; constraints are handled elsewhere
                    return;
                }

                if (t is TypeSpecification spec)
                {
                    switch (spec)
                    {
                        case ByReferenceType br:
                            Visit(br.ElementType);
                            break;
                        case PointerType ptr:
                            Visit(ptr.ElementType);
                            break;
                        case ArrayType arr:
                            Visit(arr.ElementType);
                            break;
                        case PinnedType pinned:
                            Visit(pinned.ElementType);
                            break;
                        case SentinelType sentinel:
                            Visit(sentinel.ElementType);
                            break;
                        case OptionalModifierType opt:
                            Visit(opt.ElementType);
                            Visit(opt.ModifierType);
                            break;
                        case RequiredModifierType req:
                            Visit(req.ElementType);
                            Visit(req.ModifierType);
                            break;
                        case GenericInstanceType gi:
                            Visit(gi.ElementType);
                            foreach (var ga in gi.GenericArguments)
                                Visit(ga);
                            break;
#if MONO_CECIL_FUNCTION_POINTER
                        case FunctionPointerType fp:
                            Visit(fp.ReturnType);
                            foreach (var p in fp.Parameters)
                                Visit(p.ParameterType);
                            break;
#endif
                        default:
                            // fallback to element type
                            Visit(spec.ElementType);
                            break;
                    }
                    return;
                }

                // Plain type reference
                var ns = EffectiveNamespace(t);
                if (string.IsNullOrEmpty(ns))
                    return; // ignore special/no-namespace types
                if (!cfg.IsAllowedNamespace(ns))
                {
                    findings.Add(
                        new Finding
                        {
                            RootType = EffectiveFullName(root),
                            ExternalTypeFullName = FormatTypeRef(t),
                            ExternalNamespace = ns,
                            Path = [.. path],
                        }
                    );
                }
            }
        }

        private static string EffectiveNamespace(TypeReference tr)
        {
            if (!string.IsNullOrEmpty(tr.Namespace))
                return tr.Namespace;

            // For nested TypeReferences, DeclaringType carries the namespace
            var dt = tr.DeclaringType;
            while (dt != null)
            {
                if (!string.IsNullOrEmpty(dt.Namespace))
                    return dt.Namespace;
                dt = dt.DeclaringType;
            }

            return tr.Namespace ?? "";
        }

        private static string FormatMethodSig(MethodDefinition m)
        {
            // e.g., "Foo<T>(int, string)"
            var name = m.Name;
            if (m.HasGenericParameters)
            {
                name += "<" + string.Join(", ", m.GenericParameters.Select(g => g.Name)) + ">";
            }

            var parms = string.Join(", ", m.Parameters.Select(p => FormatTypeRef(p.ParameterType)));
            return $"{name}({parms})";
        }

        private static string FormatTypeRef(TypeReference t)
        {
            try
            {
                // Human-readable, but not fully C#-ized; good enough for diagnostics.
                if (t is GenericInstanceType gi)
                {
                    var el = FormatTypeRef(gi.ElementType);
                    var args = string.Join(", ", gi.GenericArguments.Select(FormatTypeRef));
                    return $"{el}<{args}>";
                }

                if (t.DeclaringType != null)
                {
                    // Nested types: Namespace.Outer+Inner
                    var ns = EffectiveNamespace(t);
                    var chain = new Stack<string>();
                    var cur = t;
                    while (cur != null)
                    {
                        chain.Push(cur.Name);
                        cur = cur.DeclaringType;
                    }
                    var nested = string.Join("+", chain);
                    return string.IsNullOrEmpty(ns) ? nested : $"{ns}.{nested}";
                }

                if (!string.IsNullOrEmpty(t.Namespace))
                    return $"{t.Namespace}.{t.Name}";
                return t.Name;
            }
            catch (Exception)
            {
                // In case of any errors formatting a type reference, return a simple fallback
                return t.FullName;
            }
        }

        private static List<string> Extend(List<string> path, string segment)
        {
            var copy = new List<string>(path.Count + 1);
            copy.AddRange(path);
            copy.Add(segment);
            return copy;
        }
    }

    internal sealed class AnalysisResult
    {
        public List<Finding> Findings { get; init; } = [];
    }

    internal sealed class Finding
    {
        public string RootType { get; init; } = "";
        public string ExternalTypeFullName { get; init; } = "";
        public string ExternalNamespace { get; init; } = "";
        public string[] Path { get; init; } = [];
    }

    [JsonSerializable(typeof(AnalysisResult))]
    [JsonSerializable(typeof(Finding))]
    internal partial class ApiLeakDetectorJsonContext : JsonSerializerContext
    {
    }
}
