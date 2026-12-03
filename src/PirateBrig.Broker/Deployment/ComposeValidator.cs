using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

namespace PirateBrig.Broker.Deployment;

public sealed record ComposeIssue(string Severity, string Code, string Summary);

/// <summary>Non-secret, normalized view of one service. Environment values, command lines and file contents are never kept.</summary>
public sealed record ComposeServiceModel(string Name, string Image, string? ImageDigest, IReadOnlyList<string> Ports, IReadOnlyList<string> NamedVolumes, IReadOnlyList<string> EnvironmentNames, IReadOnlyList<string> DependsOn);

public sealed record ComposeModel(IReadOnlyList<ComposeServiceModel> Services, IReadOnlyList<string> NamedVolumes, IReadOnlyList<string> Networks);

public sealed record ComposeValidation(bool Valid, string Digest, ComposeModel Model, IReadOnlyList<ComposeIssue> Issues);

/// <summary>
/// Offline validation of an administrator-staged Compose file against a deployment safety policy. It never runs
/// Compose, never pulls an image and never resolves interpolation. Anything it does not understand is an error, not
/// a pass. The file's own text is hashed but not returned; issues name the service and rule only.
/// </summary>
public static partial class ComposeValidator
{
    public const int MaxBytes = 256 * 1024;
    private const int MaxNodes = 20_000;
    private const int MaxServices = 64;

    [GeneratedRegex(@"^[a-z0-9][a-z0-9_.-]{0,62}\z")]
    private static partial Regex NamePattern();

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9._/:-]{0,200})@sha256:[0-9a-f]{64}\z")]
    private static partial Regex PinnedImage();

    [GeneratedRegex(@"^(?:(?<ip>[0-9.]+):)?(?<host>[0-9]{1,5}):(?<container>[0-9]{1,5})(?:/(?<proto>tcp|udp))?\z")]
    private static partial Regex PortPattern();

    private static readonly HashSet<string> AllowedTopLevel = new(StringComparer.Ordinal) { "name", "services", "volumes", "networks", "version" };

    private static readonly HashSet<string> AllowedServiceKeys = new(StringComparer.Ordinal)
    {
        "image", "ports", "volumes", "environment", "depends_on", "restart", "healthcheck", "networks", "expose", "labels", "deploy",
        "mem_limit", "cpus", "read_only", "user", "stop_grace_period", "container_name", "hostname", "tmpfs", "init", "logging",
    };

    /// <summary>Keys that grant host-level power, pull in unreviewed files, or run arbitrary build steps.</summary>
    private static readonly Dictionary<string, string> ForbiddenServiceKeys = new(StringComparer.Ordinal)
    {
        ["privileged"] = "privileged_container", ["cap_add"] = "added_capabilities", ["devices"] = "device_access", ["device_cgroup_rules"] = "device_access",
        ["network_mode"] = "host_namespace", ["pid"] = "host_namespace", ["ipc"] = "host_namespace", ["uts"] = "host_namespace", ["userns_mode"] = "host_namespace", ["cgroup"] = "host_namespace",
        ["security_opt"] = "weakened_isolation", ["sysctls"] = "weakened_isolation", ["cgroup_parent"] = "weakened_isolation",
        ["build"] = "build_execution", ["env_file"] = "external_file", ["extends"] = "external_file", ["secrets"] = "external_secret", ["configs"] = "external_file",
        ["volumes_from"] = "shared_volumes", ["entrypoint"] = "command_override", ["command"] = "command_override", ["extra_hosts"] = "host_mapping", ["dns"] = "dns_override",
        ["runtime"] = "runtime_override", ["develop"] = "build_execution", ["post_start"] = "lifecycle_hook", ["pre_stop"] = "lifecycle_hook",
    };

    public static ComposeValidation Validate(string yaml, IReadOnlySet<string>? allowedPublicPorts = null)
    {
        var bytes = Encoding.UTF8.GetBytes(yaml);
        var digest = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(bytes));
        var issues = new List<ComposeIssue>();
        var empty = new ComposeModel([], [], []);
        void Error(string code, string summary) => issues.Add(new ComposeIssue("error", code, summary));
        void Warn(string code, string summary) => issues.Add(new ComposeIssue("warning", code, summary));

        if (bytes.Length == 0 || bytes.Length > MaxBytes) { Error("size", "file is empty or larger than the limit"); return new ComposeValidation(false, digest, empty, issues); }
        // Interpolation can pull values from the deployment environment, including secrets, at apply time.
        if (yaml.Contains("${", StringComparison.Ordinal) || Regex.IsMatch(yaml, @"(?<!\$)\$[A-Za-z_]", RegexOptions.None, TimeSpan.FromMilliseconds(250)))
            Error("interpolation", "variable interpolation is not permitted in a staged revision");

        YamlMappingNode root;
        try
        {
            // First pass over raw events: anchors and aliases are refused outright, which removes expansion attacks,
            // and the document count and size are bounded before any tree is built.
            var parser = new Parser(new StringReader(yaml));
            var nodes = 0; var documents = 0;
            while (parser.MoveNext())
            {
                if (++nodes > MaxNodes) { Error("size", "document has too many nodes"); return new ComposeValidation(false, digest, empty, issues); }
                switch (parser.Current)
                {
                    case AnchorAlias: Error("alias", "YAML aliases are not permitted"); return new ComposeValidation(false, digest, empty, issues);
                    case NodeEvent n when !n.Anchor.IsEmpty: Error("alias", "YAML anchors are not permitted"); return new ComposeValidation(false, digest, empty, issues);
                    case NodeEvent n when !n.Tag.IsEmpty && !n.Tag.IsNonSpecific && !n.Tag.Value.StartsWith("tag:yaml.org,2002:", StringComparison.Ordinal):
                        Error("tag", "custom YAML tags are not permitted"); return new ComposeValidation(false, digest, empty, issues);
                    case DocumentStart: documents++; break;
                }
            }
            if (documents != 1) { Error("syntax", "exactly one YAML document is required"); return new ComposeValidation(false, digest, empty, issues); }

            var stream = new YamlStream();
            stream.Load(new StringReader(yaml));
            if (stream.Documents[0].RootNode is not YamlMappingNode map) { Error("syntax", "top level must be a mapping"); return new ComposeValidation(false, digest, empty, issues); }
            root = map;
        }
        catch (Exception e) when (e is YamlException or InvalidOperationException or ArgumentException)
        {
            // The parser's message can quote file content, so it is not surfaced.
            Error("syntax", "the file is not valid YAML");
            return new ComposeValidation(false, digest, empty, issues);
        }

        foreach (var key in root.Children.Keys.OfType<YamlScalarNode>().Select(k => k.Value ?? ""))
            if (!AllowedTopLevel.Contains(key))
                Error(key is "include" or "secrets" or "configs" or "x-" ? "external_file" : "unknown_key", $"top-level key '{Safe(key)}' is not permitted");

        var namedVolumes = MapKeys(root, "volumes");
        var networks = MapKeys(root, "networks");
        foreach (var v in MapEntries(root, "volumes"))
            if (v.Value is YamlMappingNode vm && (vm.Children.Keys.OfType<YamlScalarNode>().Any(k => k.Value is "driver_opts" or "external" or "driver")))
                Error("volume_options", $"volume '{Safe(v.Key)}' uses a driver, driver options or an external reference");
        foreach (var n in MapEntries(root, "networks"))
            if (n.Value is YamlMappingNode nm && nm.Children.Keys.OfType<YamlScalarNode>().Any(k => k.Value is "external" or "driver" or "driver_opts"))
                Error("network_options", $"network '{Safe(n.Key)}' uses a driver or an external reference");

        var services = new List<ComposeServiceModel>();
        var serviceEntries = MapEntries(root, "services").ToList();
        if (serviceEntries.Count == 0) Error("no_services", "no services are defined");
        if (serviceEntries.Count > MaxServices) Error("size", "too many services");

        foreach (var (name, node) in serviceEntries.Take(MaxServices))
        {
            if (!NamePattern().IsMatch(name)) { Error("service_name", "a service name is not a plain identifier"); continue; }
            if (node is not YamlMappingNode svc) { Error("syntax", $"service '{name}' is not a mapping"); continue; }

            foreach (var key in svc.Children.Keys.OfType<YamlScalarNode>().Select(k => k.Value ?? ""))
            {
                if (ForbiddenServiceKeys.TryGetValue(key, out var code)) Error(code, $"service '{name}' uses '{key}'");
                else if (!AllowedServiceKeys.Contains(key)) Error("unknown_key", $"service '{name}' uses an unrecognized key");
            }

            var image = Scalar(svc, "image");
            string? imageDigest = null;
            if (image is null) Error("no_image", $"service '{name}' has no image");
            else if (!PinnedImage().IsMatch(image)) Error("unpinned_image", $"service '{name}' image is not pinned by digest");
            else imageDigest = image[(image.IndexOf('@') + 1)..];

            var ports = new List<string>();
            foreach (var p in Sequence(svc, "ports"))
            {
                if (p is not YamlScalarNode ps || ps.Value is null || !PortPattern().IsMatch(ps.Value)) { Error("port_format", $"service '{name}' has a port entry that is not in host:container form"); continue; }
                var m = PortPattern().Match(ps.Value);
                var hostPort = int.Parse(m.Groups["host"].Value, System.Globalization.CultureInfo.InvariantCulture);
                var containerPort = int.Parse(m.Groups["container"].Value, System.Globalization.CultureInfo.InvariantCulture);
                if (hostPort is < 1 or > 65535 || containerPort is < 1 or > 65535) { Error("port_format", $"service '{name}' has a port out of range"); continue; }
                var ip = m.Groups["ip"].Success ? m.Groups["ip"].Value : "0.0.0.0";
                var proto = m.Groups["proto"].Success ? m.Groups["proto"].Value : "tcp";
                // Binding on all interfaces exposes the port to the network. It needs explicit administrative allowance.
                if (ip != "127.0.0.1" && allowedPublicPorts?.Contains($"{hostPort}/{proto}") != true)
                    Error("public_binding", $"service '{name}' publishes host port {hostPort}/{proto} beyond loopback");
                ports.Add($"{ip}:{hostPort}:{containerPort}/{proto}");
            }

            var volumes = new List<string>();
            foreach (var v in Sequence(svc, "volumes"))
            {
                if (v is not YamlScalarNode vs || vs.Value is null) { Error("volume_format", $"service '{name}' uses a long-form volume"); continue; }
                var source = vs.Value.Split(':')[0];
                // A source that is not a declared named volume is a host path (or an implicit one): refused.
                if (!NamePattern().IsMatch(source) || !namedVolumes.Contains(source)) Error("host_mount", $"service '{name}' mounts something other than a declared named volume");
                else volumes.Add(source);
            }

            var envNames = new List<string>();
            if (svc.Children.TryGetValue(new YamlScalarNode("environment"), out var env))
            {
                if (env is YamlMappingNode em) envNames.AddRange(em.Children.Keys.OfType<YamlScalarNode>().Select(k => k.Value ?? ""));
                else if (env is YamlSequenceNode es) envNames.AddRange(es.Children.OfType<YamlScalarNode>().Select(e => (e.Value ?? "").Split('=')[0]));
                if (envNames.Any(n => !Regex.IsMatch(n, "^[A-Za-z_][A-Za-z0-9_]{0,127}\\z"))) Error("environment_name", $"service '{name}' has an invalid environment variable name");
                // Values are deliberately not read into the model. Their presence is noted for the reviewer.
                if (envNames.Any(n => Regex.IsMatch(n, "(?i)pass|secret|token|key|credential"))) Warn("inline_secret", $"service '{name}' sets a variable whose name suggests a secret; prefer a secret store");
            }

            var dependsOn = svc.Children.TryGetValue(new YamlScalarNode("depends_on"), out var dep)
                ? dep switch { YamlSequenceNode ds => ds.Children.OfType<YamlScalarNode>().Select(d => d.Value ?? "").ToList(), YamlMappingNode dm => dm.Children.Keys.OfType<YamlScalarNode>().Select(d => d.Value ?? "").ToList(), _ => new List<string>() }
                : [];

            if (Scalar(svc, "user") is "root" or "0" or "0:0") Warn("root_user", $"service '{name}' runs as root");
            services.Add(new ComposeServiceModel(name, image is null ? "" : image[..Math.Max(0, image.IndexOf('@'))], imageDigest, ports, volumes, envNames.Where(n => n.Length > 0).Order(StringComparer.Ordinal).ToList(), dependsOn.Order(StringComparer.Ordinal).ToList()));
        }

        var names = services.Select(s => s.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var s in services)
            if (s.DependsOn.Any(d => !names.Contains(d))) Error("dependency", $"service '{s.Name}' depends on a service that is not defined");

        var model = new ComposeModel(services.OrderBy(s => s.Name, StringComparer.Ordinal).ToList(), namedVolumes.Order(StringComparer.Ordinal).ToList(), networks.Order(StringComparer.Ordinal).ToList());
        return new ComposeValidation(issues.All(i => i.Severity != "error"), digest, model, issues.Take(100).ToList());
    }

    private static string Safe(string s) => NamePattern().IsMatch(s) ? s : "(unnamed)";

    private static IEnumerable<(string Key, YamlNode Value)> MapEntries(YamlMappingNode map, string key)
    {
        if (!map.Children.TryGetValue(new YamlScalarNode(key), out var node) || node is not YamlMappingNode m) yield break;
        foreach (var (k, v) in m.Children)
            if (k is YamlScalarNode ks) yield return (ks.Value ?? "", v);
    }

    private static HashSet<string> MapKeys(YamlMappingNode map, string key) => MapEntries(map, key).Select(e => e.Key).ToHashSet(StringComparer.Ordinal);

    private static string? Scalar(YamlMappingNode map, string key) =>
        map.Children.TryGetValue(new YamlScalarNode(key), out var node) && node is YamlScalarNode s ? s.Value : null;

    private static IEnumerable<YamlNode> Sequence(YamlMappingNode map, string key) =>
        map.Children.TryGetValue(new YamlScalarNode(key), out var node) && node is YamlSequenceNode s ? s.Children : [];

    /// <summary>What changes between two validated revisions, described without quoting file content.</summary>
    public static IReadOnlyList<string> Diff(ComposeModel? current, ComposeModel next)
    {
        var changes = new List<string>();
        if (current is null) changes.Add("first deployment of this project");
        var before = (current?.Services ?? []).ToDictionary(s => s.Name, StringComparer.Ordinal);
        foreach (var s in next.Services)
        {
            if (!before.TryGetValue(s.Name, out var old)) { changes.Add($"service {s.Name} is added"); continue; }
            if (old.ImageDigest != s.ImageDigest) changes.Add($"service {s.Name} image digest changes");
            if (!old.Ports.SequenceEqual(s.Ports)) changes.Add($"service {s.Name} published ports change");
            if (!old.NamedVolumes.SequenceEqual(s.NamedVolumes)) changes.Add($"service {s.Name} volumes change");
            if (!old.EnvironmentNames.SequenceEqual(s.EnvironmentNames)) changes.Add($"service {s.Name} environment variable names change");
        }
        foreach (var name in before.Keys.Except(next.Services.Select(s => s.Name))) changes.Add($"service {name} is removed");
        if (current is not null && !current.NamedVolumes.SequenceEqual(next.NamedVolumes)) changes.Add("declared volumes change");
        if (changes.Count == 0) changes.Add("no structural change detected; values that are not modelled may differ");
        return changes.Take(50).ToList();
    }
}
