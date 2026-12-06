using System.Net;
using System.Text;
using System.Text.Json;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// Typed operations of the SSH connection (ADR 043): system resources, systemd, Docker and, in later steps, Kubernetes and files. The agent sends a
/// closed set of fields; the broker decides the verdict from the connection's own settings and builds what runs on the host itself. No text an
/// agent sends is ever run as a command here.
/// </summary>
public sealed partial class SshConnector
{
    private static readonly OperationDef[] TypedOperations =
    [
        new("system_resources", "Look at system resources",
            "Show the processor, memory, swap, disk and network figures, the load and the uptime of the remote host of the SSH connection you name. A read-only snapshot of fixed figures, taken by the reviewed helper on that host or, on a connection that uses the login shell, read with fixed read-only commands (ssh_permissions says which; the processor percentage is then left out). No command of yours is run. It describes the remote host, never the machine you are running on.",
            Schema.Element(Schema.Obj([])), Risk.Read, true),
        new("systemd_read", "Look at systemd services",
            "Read-only look at the systemd services of the remote host of the SSH connection you name: list_units (all services and their state: which services are running, failed or stopped; like systemctl), list_timers, status of one unit (state, main process, last start, restarts) and logs of one unit (the last lines from the journal). Needs a unit such as nginx.service for status and logs.",
            Schema.Element(Schema.Obj(["action"], ("action", Schema.Enum(["list_units", "list_timers", "status", "logs"])), ("unit", Schema.Str(128, "A unit such as nginx.service (a .service, .timer or .socket).")), ("lines", Schema.Int(1, 500, "For logs: how many of the last lines. Default 100.")))), Risk.Read, true),
        new("systemd_update", "Start, stop or restart a systemd service",
            "Start, stop, restart, reload or try_restart one systemd unit on the remote host of the SSH connection you name. The units of the SSH service, the message bus and systemd itself are never available. Check the result with systemd_read afterwards; if the answer is outcome_unknown, look before you repeat.",
            Schema.Element(Schema.Obj(["action", "unit"], ("action", Schema.Enum(["start", "stop", "restart", "reload", "try_restart"])), ("unit", Schema.Str(128, "A unit such as nginx.service.")))), Risk.Write, false),
        new("systemd_write", "Enable, disable or mask a systemd service",
            "Change how systemd treats a unit on the remote host of the SSH connection you name: enable or disable it at boot, mask or unmask it, or reload systemd's configuration (daemon_reload, no unit). The units of the SSH service, the message bus and systemd itself are never available.",
            Schema.Element(Schema.Obj(["action"], ("action", Schema.Enum(["enable", "disable", "mask", "unmask", "daemon_reload"])), ("unit", Schema.Str(128, "A unit such as nginx.service. Leave out for daemon_reload.")))), Risk.Destructive, false),
        new("docker_read", "Look at Docker containers",
            "Read-only look at Docker on the remote host of the SSH connection you name: list_containers (which containers are running or stopped: name, image, state, ports; like docker ps), inspect one container (state, image, restarts, restart policy), logs (the last lines), stats (a one-time reading of processor, memory, network and disk per container) and list_images. Environment variables and mounts are never shown. The owner may limit this to certain containers.",
            Schema.Element(Schema.Obj(["action"], ("action", Schema.Enum(["list_containers", "inspect", "logs", "stats", "list_images"])), ("container", Schema.Str(128, "A container name (or id), for inspect and logs.")), ("lines", Schema.Int(1, 500, "For logs: how many of the last lines. Default 100.")))), Risk.Read, true),
        new("docker_update", "Start, stop or restart a Docker container",
            "Start, stop, restart, pause or unpause one container on the remote host of the SSH connection you name. A stop or restart gives the program ten seconds before the engine ends it. Check the result with docker_read afterwards; if the answer is outcome_unknown, look before you repeat.",
            Schema.Element(Schema.Obj(["action", "container"], ("action", Schema.Enum(["start", "stop", "restart", "pause", "unpause"])), ("container", Schema.Str(128, "A container name.")))), Risk.Write, false),
        new("docker_write", "Pull an image, rename a container or set its restart policy",
            "On the remote host of the SSH connection you name: pull an image (image), rename a container (container and newName) or set a container's restart policy (container and restartPolicy). It does not create or start containers.",
            Schema.Element(Schema.Obj(["action"], ("action", Schema.Enum(["pull", "rename", "set_restart_policy"])), ("image", Schema.Str(255, "For pull: an image such as nginx:1.27 or registry.example.com/team/app:2.1.")), ("container", Schema.Str(128, "For rename and set_restart_policy: the container.")),
                ("newName", Schema.Str(128, "For rename: the new name.")), ("restartPolicy", Schema.Enum(["no", "on-failure", "unless-stopped", "always"], "For set_restart_policy.")))), Risk.Write, false),
        new("docker_delete", "Remove a Docker container or image",
            "Remove one stopped container (remove_container) or one image (remove_image) on the remote host of the SSH connection you name. Never forced, and a container's volumes are never removed. A running container, or an image in use, is refused by Docker.",
            Schema.Element(Schema.Obj(["action"], ("action", Schema.Enum(["remove_container", "remove_image"])), ("container", Schema.Str(128, "For remove_container.")), ("image", Schema.Str(255, "For remove_image.")))), Risk.Destructive, false),
        new("kubernetes_read", "Look at a Kubernetes cluster",
            "Read-only look at the Kubernetes cluster that the remote host of the SSH connection you name can reach with its own restricted account: get (list or show one kind of thing, wide: pods, deployments, statefulsets, daemonsets, replicasets, jobs, cronjobs, services, ingresses, volume claims, events, nodes or namespaces; this is how to see which deployments and pods are running, like kubectl get), describe (nodes, services, ingresses and volume claims only), logs of a pod (the last lines), top (processor and memory of pods or nodes) and rollout_status. Secrets and config maps are never available. The owner may limit this to certain namespaces: name the namespace for anything that lives in one.",
            Schema.Element(Schema.Obj(["action"], ("action", Schema.Enum(["get", "describe", "logs", "top", "rollout_status"])),
                ("kind", Schema.Enum(SshArgv.KubeKinds, "What to get, describe, top (pods or nodes) or roll out (deployments, statefulsets, daemonsets).")), ("namespace", Schema.Str(63, "The namespace, for anything that lives in one.")), ("name", Schema.Str(253, "One object's name. Leave out of get to list all of the kind.")),
                ("container", Schema.Str(63, "For logs: a container of the pod. Leave out for the default.")), ("lines", Schema.Int(1, 500, "For logs: how many of the last lines. Default 100.")), ("allNamespaces", Schema.Bool("For get: all namespaces at once. Refused when the owner limited the connection to certain namespaces.")))), Risk.Read, true),
        new("kubernetes_update", "Restart, scale or cordon in Kubernetes",
            "In the cluster that the remote host of the SSH connection you name can reach: rollout_restart a deployment, statefulset or daemonset, scale a deployment or statefulset (0 to 50 replicas), or cordon or uncordon a node (not available when the owner limited the connection to certain namespaces). Check the result with kubernetes_read afterwards; if the answer is outcome_unknown, look before you repeat.",
            Schema.Element(Schema.Obj(["action"], ("action", Schema.Enum(["rollout_restart", "scale", "cordon", "uncordon"])), ("kind", Schema.Enum(SshArgv.KubeWorkloads, "For rollout_restart and scale.")), ("namespace", Schema.Str(63)), ("name", Schema.Str(253, "The object, or the node for cordon and uncordon.")), ("replicas", Schema.Int(0, 50, "For scale.")))), Risk.Write, false),
        new("kubernetes_write", "Roll back or change an image in Kubernetes",
            "In the cluster that the remote host of the SSH connection you name can reach: rollout_undo a deployment, statefulset or daemonset (to the previous revision, or to a revision number), or set_image to change the image of one container of a deployment, statefulset or daemonset. It does not apply manifests or create anything.",
            Schema.Element(Schema.Obj(["action", "kind", "namespace", "name"], ("action", Schema.Enum(["rollout_undo", "set_image"])), ("kind", Schema.Enum(SshArgv.KubeWorkloads)), ("namespace", Schema.Str(63)), ("name", Schema.Str(253)),
                ("container", Schema.Str(63, "For set_image: the container to change.")), ("image", Schema.Str(255, "For set_image: the new image.")), ("toRevision", Schema.Int(1, 100000, "For rollout_undo: a revision number. Leave out for the previous one.")))), Risk.Destructive, false),
        new("kubernetes_delete", "Delete a pod or job in Kubernetes",
            "Delete one pod (delete_pod) or one job (delete_job) by name in the cluster that the remote host of the SSH connection you name can reach. Never forced, never by selector, never all at once.",
            Schema.Element(Schema.Obj(["action", "namespace", "name"], ("action", Schema.Enum(["delete_pod", "delete_job"])), ("namespace", Schema.Str(63)), ("name", Schema.Str(253)))), Risk.Destructive, false),
        new("fs_read", "Look at files on a Linux host",
            "Look at files and directories on the remote host of the SSH connection you name (never on your own machine; use your own tools for that). action list shows the entries of a directory, stat shows the type, size, mode and modified time of one path, read returns the text of a file, up to 48 KiB at a time (continue with offset). A path is absolute, or starts with ~/ for the home directory of the SSH account; it has no '.' or '..' parts and no link is followed. Credentials, keys, shell history and the system's own settings are never available. Call ssh_files first to see where you may go.",
            Schema.Element(Schema.Obj(["action", "path"], ("action", Schema.Enum(["list", "stat", "read"])), ("path", Schema.Str(FsPath.MaxLength, "An absolute path, or ~ or ~/relative for the home directory of the SSH account.")),
                ("offset", Schema.Int(0, 1_000_000_000, "For read: the byte to start at. Default 0.")), ("length", Schema.Int(1, FsPolicy.MaxContentBytes, "For read: how many bytes at most. Default and maximum 49152.")))), Risk.Read, true),
        new("fs_create", "Create a file or directory on a Linux host",
            "Create one new file (with its content) or one new directory on the remote host of the SSH connection you name. It fails if the path already exists, and the parent directory must exist. Content is at most 48 KiB, or 6 KiB on a connection that runs through the login shell (ssh_files says which). Use fs_write to replace an existing file. Check the result with fs_read afterwards; if the answer is outcome_unknown, look before you repeat.",
            Schema.Element(Schema.Obj(["action", "path"], ("action", Schema.Enum(["create_file", "create_directory"])), ("path", Schema.Str(FsPath.MaxLength, "An absolute path, or ~/relative.")),
                ("content", Schema.Str(65_536, "For create_file: the content. Leave out for an empty file.")), ("encoding", Schema.Enum(["utf8", "base64"], "How content is written. Default utf8.")),
                ("mode", Schema.Enum(["0600", "0640", "0644", "0700", "0750", "0755"], "The permissions of the new item. Default 0600 for a file and 0755 for a directory.")))), Risk.Write, false),
        new("fs_write", "Replace the content of a file on a Linux host",
            "Replace the whole content of one existing regular file on the remote host of the SSH connection you name. It is written to a new file next to it and renamed into place, so a reader sees the old file or the new one, and the file keeps its permissions. Content is at most 48 KiB, or 6 KiB on a connection that runs through the login shell (ssh_files says which). To change part of a file use fs_modify. Check the result with fs_read afterwards; if the answer is outcome_unknown, look before you repeat.",
            Schema.Element(Schema.Obj(["path", "content"], ("path", Schema.Str(FsPath.MaxLength, "An absolute path, or ~/relative.")), ("content", Schema.Str(65_536, "The new content of the whole file.", min: 0)), ("encoding", Schema.Enum(["utf8", "base64"], "How content is written. Default utf8.")))), Risk.Destructive, false),
        new("fs_modify", "Change part of a file, rename it or set its permissions",
            "Change one existing file or directory on the remote host of the SSH connection you name: append content to a file (6 KiB at most through the login shell), replace_text (every exact occurrence of 'old' becomes 'new'; it must occur exactly expectedCount times or nothing is changed), rename (to a path that does not exist yet, inside the same permitted area) or chmod (an octal mode such as 0640, never with special bits or write for everyone). Check the result with fs_read afterwards; if the answer is outcome_unknown, look before you repeat.",
            Schema.Element(Schema.Obj(["action", "path"], ("action", Schema.Enum(["append", "replace_text", "rename", "chmod"])), ("path", Schema.Str(FsPath.MaxLength, "An absolute path, or ~/relative.")),
                ("content", Schema.Str(65_536, "For append: the text to add.")), ("encoding", Schema.Enum(["utf8", "base64"], "For append: how content is written. Default utf8.")),
                ("old", Schema.Str(FsPolicy.MaxReplaceOld, "For replace_text: the exact text to find.")), ("new", Schema.Str(FsPolicy.MaxReplaceNew, "For replace_text: the text to put in its place.", min: 0)), ("expectedCount", Schema.Int(1, 100, "For replace_text: how many times 'old' must occur.")),
                ("to", Schema.Str(FsPath.MaxLength, "For rename: the new path.")), ("mode", Schema.Str(4, "For chmod: an octal mode such as 0640 or 750.", min: 3)))), Risk.Destructive, false),
        new("fs_delete", "Delete a file or an empty directory on a Linux host",
            "Delete one regular file or one empty directory on the remote host of the SSH connection you name. Never a directory with things in it, never a link's target, never recursive.",
            Schema.Element(Schema.Obj(["path"], ("path", Schema.Str(FsPath.MaxLength, "An absolute path, or ~/relative.")))), Risk.Destructive, false),
    ];

    /// <summary>The settings class an operation belongs to, as <c>ssh_permissions</c> names it.</summary>
    internal static string ClassOf(string operation) => operation switch
    {
        "system_resources" => "resources",
        _ when operation.StartsWith("systemd_", StringComparison.Ordinal) => "systemd",
        _ when operation.StartsWith("docker_", StringComparison.Ordinal) => "docker",
        _ when operation.StartsWith("kubernetes_", StringComparison.Ordinal) => "kubernetes",
        _ when operation.StartsWith("fs_", StringComparison.Ordinal) => "files",
        _ => "commands",
    };

    private static string? ModeFor(string operation, Config c) => operation switch
    {
        "system_resources" => c.Resources,
        "systemd_read" => c.Systemd?.Read, "systemd_update" => c.Systemd?.Update, "systemd_write" => c.Systemd?.Write,
        "docker_read" => c.Docker?.Read, "docker_update" => c.Docker?.Update, "docker_write" => c.Docker?.Write, "docker_delete" => c.Docker?.Delete,
        "kubernetes_read" => c.Kubernetes?.Read, "kubernetes_update" => c.Kubernetes?.Update, "kubernetes_write" => c.Kubernetes?.Write, "kubernetes_delete" => c.Kubernetes?.Delete,
        // For files this is the most permissive setting of any path; the one that applies to a request depends on its path (see FsPolicy.Resolve).
        _ when operation.StartsWith("fs_", StringComparison.Ordinal) => FsPolicy.Best(c.Files, operation[3..]),
        _ => null,
    };

    /// <summary>The classes that can be carried out through the login shell, without the helper (ADR 048). A class joins this set when its shell code is in place.</summary>
    internal static readonly IReadOnlySet<string> ShellReady = new HashSet<string>(StringComparer.Ordinal) { "resources", "systemd", "docker", "kubernetes", "files" };

    /// <summary>
    /// How a class of typed operations reaches the host on this connection: <c>helper</c> (strict mode), <c>shell</c> (standard mode, and the owner allowed this class
    /// through the login shell) or <c>none</c>. This is the one place that decides, so a class is never offered over a path it cannot take.
    /// </summary>
    internal static string Via(Config c, string cls) =>
        c.Mode == "strict" ? "helper" : c.ViaShell is { } v && v.Contains(cls, StringComparer.Ordinal) && ShellReady.Contains(cls) ? "shell" : "none";

    private static bool TypedOffered(string operation, Config c) =>
        TypedOperations.Any(o => o.Name == operation) && Via(c, ClassOf(operation)) != "none" && (c.AllowEverything || ModeFor(operation, c) is not null);

    private static bool AnyTypedConfigured(Config c) =>
        c.AllowEverything || SshAccessRules.AnyTyped(c.Resources, c.Systemd, c.Docker, c.Kubernetes, c.Files);

    /// <summary>One line per operation the agent is offered on this connection: what class it belongs to and how the owner set that class.</summary>
    public IReadOnlyList<(string Operation, string Class, string Setting, string Via)> Settings(JsonElement config)
    {
        var c = Read(config);
        var rows = new List<(string, string, string, string)>();
        foreach (var op in TypedOperations)
            if (TypedOffered(op.Name, c)) rows.Add((op.Name, ClassOf(op.Name), c.AllowEverything ? "everything" : ModeFor(op.Name, c) ?? AccessMode.Off, Via(c, ClassOf(op.Name))));
        return rows;
    }

    /// <summary>What limits the owner put on a class, for <c>ssh_permissions</c>. Null when there is none.</summary>
    public object? Limits(JsonElement config)
    {
        var c = Read(config);
        var docker = c.Docker is { OnlyContainers: true } && !c.AllowEverything ? c.Docker.Containers ?? [] : null;
        var spaces = c.Kubernetes is { OnlyNamespaces: true } && !c.AllowEverything ? c.Kubernetes.Namespaces ?? [] : null;
        return docker is null && spaces is null ? null : new { dockerContainers = docker, kubernetesNamespaces = spaces };
    }

    // ---------------------------------------------------------------- judgement

    private sealed record CommandOutput(int Status, string Stdout, string Stderr, bool Truncated);

    /// <summary>
    /// One typed request, worked out from the saved settings and the closed arguments: its class and how the owner set it, the sentence an approver sees,
    /// and what will be sent. <c>Floor</c> is a refusal no setting lifts; <c>Scope</c> is one that "allow everything" lifts.
    /// </summary>
    private sealed record TypedCall(string Class, string? Mode, string Summary, TimeSpan Timeout, ArgvPlan? Argv = null, object? Request = null,
        string? Floor = null, string? Scope = null, bool Mutation = false, Func<CommandOutput, object>? Project = null, Func<JsonElement, object>? ProjectHelper = null);

    private sealed record NoArgs;
    private sealed record SystemdArgs(string Action, string? Unit = null, int? Lines = null);
    private sealed record KubeArgs(string Action, string? Kind = null, string? Name = null, string? Namespace = null, string? Container = null, string? Image = null, int? Replicas = null, int? Lines = null, int? ToRevision = null, bool? AllNamespaces = null);
    private sealed record DockerArgs(string Action, string? Container = null, string? Image = null, string? NewName = null, string? RestartPolicy = null, int? Lines = null);

    private static void Need(bool condition, string field) { if (!condition) throw ToolException.Invalid(field); }

    private static TypedCall Plan(string operation, JsonElement args, Config c, string connection)
    {
        switch (operation)
        {
            case "system_resources":
                StrictJson.Read<NoArgs>(args);
                return new TypedCall("resources", c.Resources, $"look at system resources on {connection}", TimeSpan.FromSeconds(20), Request: new { v = 2, op = "sys.resources" }, ProjectHelper: ProjectResources);
            case "systemd_read" or "systemd_update" or "systemd_write":
                return PlanSystemd(operation, StrictJson.Read<SystemdArgs>(args), c, connection);
            case "docker_read" or "docker_update" or "docker_write" or "docker_delete":
                return PlanDocker(operation, StrictJson.Read<DockerArgs>(args), c, connection);
            case "kubernetes_read" or "kubernetes_update" or "kubernetes_write" or "kubernetes_delete":
                return PlanKubernetes(operation, StrictJson.Read<KubeArgs>(args), c, connection);
            case "fs_read" or "fs_create" or "fs_write" or "fs_modify" or "fs_delete":
                return PlanFiles(operation, StrictJson.Read<FileArgs>(args), c, connection);
            default:
                throw ToolException.Invalid("operation");
        }
    }

    /// <summary>How long a typed request may take: the connection's limit, but never more than the broker's own deadline for one call allows.</summary>
    private static TimeSpan Seconds(Config c, int? atLeast = null) => TimeSpan.FromSeconds(Math.Min(100, Math.Max(c.TimeoutSeconds, atLeast ?? 1)));

    private static TypedCall PlanSystemd(string operation, SystemdArgs a, Config c, string connection)
    {
        var ctl = SshAccessRules.Program_(c.Programs, "systemctl");
        var journal = SshAccessRules.Program_(c.Programs, "journalctl");
        var sudo = SshAccessRules.Program_(c.Programs, "sudo");
        var mode = ModeFor(operation, c);
        var timeout = Seconds(c);
        if (operation == "systemd_read")
        {
            switch (a.Action)
            {
                case "list_units":
                    Need(a.Unit is null, "unit"); Need(a.Lines is null, "lines");
                    return new TypedCall("systemd", mode, $"list the systemd services on {connection}", timeout, SshArgv.ListUnits(ctl), Project: ProjectUnits);
                case "list_timers":
                    Need(a.Unit is null, "unit"); Need(a.Lines is null, "lines");
                    return new TypedCall("systemd", mode, $"list the systemd timers on {connection}", timeout, SshArgv.ListTimers(ctl), Project: o => ProjectText("list_timers", o, 48_000));
                case "status":
                    Need(SshArgv.IsUnitName(a.Unit), "unit"); Need(a.Lines is null, "lines");
                    return new TypedCall("systemd", mode, $"show the status of {a.Unit} on {connection}", timeout, SshArgv.UnitStatus(ctl, a.Unit!), Project: ProjectUnitStatus);
                case "logs":
                    Need(SshArgv.IsUnitName(a.Unit), "unit"); Need(a.Lines is null or (>= 1 and <= 500), "lines");
                    return new TypedCall("systemd", mode, $"read the last {a.Lines ?? 100} log lines of {a.Unit} on {connection}", timeout, SshArgv.UnitLogs(journal, a.Unit!, a.Lines ?? 100), Project: o => ProjectText("logs", o, 48_000));
                default: throw ToolException.Invalid("action");
            }
        }

        var allowed = operation == "systemd_update" ? new[] { "start", "stop", "restart", "reload", "try_restart" } : ["enable", "disable", "mask", "unmask", "daemon_reload"];
        Need(allowed.Contains(a.Action, StringComparer.Ordinal), "action");
        Need(a.Lines is null, "lines");
        var verb = SshArgv.SystemdVerb(a.Action)!;
        if (a.Action == "daemon_reload")
        {
            Need(a.Unit is null, "unit");
            return new TypedCall("systemd", mode, $"reload systemd's configuration on {connection}", timeout, SshArgv.SystemdChange(sudo, ctl, verb, null), Mutation: true, Project: o => ProjectChange(a.Action, o));
        }
        Need(SshArgv.IsUnitName(a.Unit), "unit");
        return new TypedCall("systemd", mode, $"{a.Action.Replace('_', ' ')} {a.Unit} on {connection}", timeout, SshArgv.SystemdChange(sudo, ctl, verb, a.Unit),
            Floor: SshArgv.IsProtectedUnit(a.Unit!) ? "this unit keeps the host reachable or running and is never changed through the broker" : null, Mutation: true, Project: o => ProjectChange(a.Action, o));
    }

    private static TypedCall PlanDocker(string operation, DockerArgs a, Config c, string connection)
    {
        var docker = SshAccessRules.Program_(c.Programs, "docker");
        var sudo = SshAccessRules.Program_(c.Programs, "sudo");
        var mode = ModeFor(operation, c);
        var timeout = Seconds(c);
        var only = c.Docker is { OnlyContainers: true } d ? d.Containers ?? [] : null;
        // A container outside the owner's list is refused. A name made only of hex digits could be read as the start of another container's id, so it never counts as listed.
        string? Scope(string? container) => only is null || (container is not null && only.Contains(container, StringComparer.Ordinal)) ? null : "this container is not in the list the owner allowed on this connection";
        string Named(string? container) { Need(SshArgv.IsContainerRef(container), "container"); return container!; }

        switch (operation)
        {
            case "docker_read":
                switch (a.Action)
                {
                    case "list_containers":
                        Need(a.Container is null, "container"); Need(a.Lines is null, "lines");
                        return new TypedCall("docker", mode, $"list the Docker containers on {connection}", timeout, SshArgv.DockerList(sudo, docker), Project: o => ProjectContainers(o, only));
                    case "list_images":
                        Need(a.Container is null, "container"); Need(a.Lines is null, "lines");
                        return new TypedCall("docker", mode, $"list the Docker images on {connection}", timeout, SshArgv.DockerImages(sudo, docker), Project: ProjectImages);
                    case "stats":
                        Need(a.Container is null, "container"); Need(a.Lines is null, "lines");
                        return new TypedCall("docker", mode, $"read the Docker container statistics on {connection}", timeout, SshArgv.DockerStats(sudo, docker), Project: o => ProjectStats(o, only));
                    case "inspect":
                        Need(a.Lines is null, "lines");
                        return new TypedCall("docker", mode, $"inspect container {Named(a.Container)} on {connection}", timeout, SshArgv.DockerInspect(sudo, docker, a.Container!), Scope: Scope(a.Container), Project: ProjectInspect);
                    case "logs":
                        Need(a.Lines is null or (>= 1 and <= 500), "lines");
                        return new TypedCall("docker", mode, $"read the last {a.Lines ?? 100} log lines of container {Named(a.Container)} on {connection}", timeout, SshArgv.DockerLogs(sudo, docker, a.Container!, a.Lines ?? 100), Scope: Scope(a.Container), Project: o => ProjectText("logs", o, 48_000, includeStderr: true));
                    default: throw ToolException.Invalid("action");
                }
            case "docker_update":
                Need(a.Action is "start" or "stop" or "restart" or "pause" or "unpause", "action");
                Need(a.Image is null && a.NewName is null && a.RestartPolicy is null && a.Lines is null, "arguments");
                return new TypedCall("docker", mode, $"{a.Action} container {Named(a.Container)} on {connection}", timeout, SshArgv.DockerUpdate(sudo, docker, a.Action, a.Container!), Scope: Scope(a.Container), Mutation: true, Project: o => ProjectChange(a.Action, o));
            case "docker_write":
                Need(a.Lines is null, "lines");
                switch (a.Action)
                {
                    case "pull":
                        Need(SshArgv.IsImageRef(a.Image), "image"); Need(a.Container is null && a.NewName is null && a.RestartPolicy is null, "arguments");
                        return new TypedCall("docker", mode, $"pull image {a.Image} on {connection}", Seconds(c, 100), SshArgv.DockerPull(sudo, docker, a.Image!), Mutation: true, Project: o => ProjectChange("pull", o));
                    case "rename":
                        Need(SshArgv.IsContainerRef(a.NewName), "newName"); Need(a.Image is null && a.RestartPolicy is null, "arguments");
                        // The new name has to be one the owner allowed too, or a rename would move a container out of the list.
                        return new TypedCall("docker", mode, $"rename container {Named(a.Container)} to {a.NewName} on {connection}", timeout, SshArgv.DockerRename(sudo, docker, a.Container!, a.NewName!), Scope: Scope(a.Container) ?? Scope(a.NewName), Mutation: true, Project: o => ProjectChange("rename", o));
                    case "set_restart_policy":
                        Need(a.RestartPolicy is "no" or "on-failure" or "unless-stopped" or "always", "restartPolicy"); Need(a.Image is null && a.NewName is null, "arguments");
                        return new TypedCall("docker", mode, $"set the restart policy of container {Named(a.Container)} to {a.RestartPolicy} on {connection}", timeout, SshArgv.DockerRestartPolicy(sudo, docker, a.Container!, a.RestartPolicy!), Scope: Scope(a.Container), Mutation: true, Project: o => ProjectChange("set_restart_policy", o));
                    default: throw ToolException.Invalid("action");
                }
            case "docker_delete":
                Need(a.Lines is null && a.NewName is null && a.RestartPolicy is null, "arguments");
                switch (a.Action)
                {
                    case "remove_container":
                        Need(a.Image is null, "image");
                        return new TypedCall("docker", mode, $"remove container {Named(a.Container)} on {connection}", timeout, SshArgv.DockerRemoveContainer(sudo, docker, a.Container!), Scope: Scope(a.Container), Mutation: true, Project: o => ProjectChange("remove_container", o));
                    case "remove_image":
                        Need(SshArgv.IsImageRef(a.Image), "image"); Need(a.Container is null, "container");
                        return new TypedCall("docker", mode, $"remove image {a.Image} on {connection}", timeout, SshArgv.DockerRemoveImage(sudo, docker, a.Image!), Mutation: true, Project: o => ProjectChange("remove_image", o));
                    default: throw ToolException.Invalid("action");
                }
            default: throw ToolException.Invalid("operation");
        }
    }

    private static TypedCall PlanKubernetes(string operation, KubeArgs a, Config c, string connection)
    {
        var kubectl = SshAccessRules.Program_(c.Programs, "kubectl");
        var mode = ModeFor(operation, c);
        var timeout = Seconds(c);
        var only = c.Kubernetes is { OnlyNamespaces: true } k ? k.Namespaces ?? [] : null;
        // With a list of namespaces, a request must name one of them. Anything that spans namespaces or belongs to none (nodes, all namespaces) is refused.
        string? Scope(string? ns, bool wide) => only is null ? null
            : wide ? "this request is not limited to one namespace, and the owner limited this connection to certain namespaces"
            : ns is not null && only.Contains(ns, StringComparer.Ordinal) ? null : "this namespace is not in the list the owner allowed on this connection";
        string Ns() { Need(SshAccessRules.IsNamespace(a.Namespace), "namespace"); return a.Namespace!; }
        string Name() { Need(SshArgv.IsKubeName(a.Name), "name"); return a.Name!; }
        string Kind(IEnumerable<string> allowed) { Need(a.Kind is not null && allowed.Contains(a.Kind, StringComparer.Ordinal), "kind"); return a.Kind!; }
        bool Unused(params object?[] values) => values.All(v => v is null);
        string Where(string? ns) => ns is null ? "" : $" in namespace {ns}";
        var cluster = SshArgv.KubeClusterKinds;

        switch (operation)
        {
            case "kubernetes_read":
                switch (a.Action)
                {
                    case "get":
                    {
                        Need(Unused(a.Container, a.Image, a.Replicas, a.Lines, a.ToRevision), "arguments");
                        var kind = Kind(SshArgv.KubeKinds);
                        var wide = a.AllNamespaces == true;
                        var clusterKind = cluster.Contains(kind, StringComparer.Ordinal);
                        if (clusterKind || wide) { Need(a.Namespace is null, "namespace"); Need(!clusterKind || !wide, "allNamespaces"); Need(!wide || a.Name is null, "name"); }
                        var ns = clusterKind || wide ? null : Ns();
                        var name = a.Name is null ? null : Name();
                        return new TypedCall("kubernetes", mode, $"get {kind}{(name is null ? "" : " " + name)}{(wide ? " in all namespaces" : Where(ns))} on {connection}", timeout, SshArgv.KubeGet(kubectl, kind, ns, wide, name), Scope: Scope(ns, clusterKind || wide), Project: o => ProjectText("get", o, 48_000));
                    }
                    case "describe":
                    {
                        Need(Unused(a.Container, a.Image, a.Replicas, a.Lines, a.ToRevision, a.AllNamespaces), "arguments");
                        var kind = Kind(SshArgv.KubeDescribeKinds);
                        var clusterKind = cluster.Contains(kind, StringComparer.Ordinal);
                        if (clusterKind) Need(a.Namespace is null, "namespace");
                        var ns = clusterKind ? null : Ns();
                        var name = Name();
                        return new TypedCall("kubernetes", mode, $"describe {kind} {name}{Where(ns)} on {connection}", timeout, SshArgv.KubeDescribe(kubectl, kind, ns, name), Scope: Scope(ns, clusterKind), Project: o => ProjectText("describe", o, 48_000));
                    }
                    case "logs":
                    {
                        Need(Unused(a.Kind, a.Image, a.Replicas, a.ToRevision, a.AllNamespaces), "arguments");
                        Need(a.Lines is null or (>= 1 and <= 500), "lines");
                        Need(a.Container is null || SshArgv.IsKubeLabel(a.Container), "container");
                        var ns = Ns(); var pod = Name();
                        return new TypedCall("kubernetes", mode, $"read the last {a.Lines ?? 100} log lines of pod {pod} in namespace {ns} on {connection}", timeout, SshArgv.KubeLogs(kubectl, ns, pod, a.Container, a.Lines ?? 100), Scope: Scope(ns, false), Project: o => ProjectText("logs", o, 48_000));
                    }
                    case "top":
                    {
                        Need(Unused(a.Name, a.Container, a.Image, a.Replicas, a.Lines, a.ToRevision, a.AllNamespaces), "arguments");
                        var kind = Kind(["pods", "nodes"]);
                        var clusterKind = kind == "nodes";
                        if (clusterKind) Need(a.Namespace is null, "namespace");
                        var ns = clusterKind ? null : Ns();
                        return new TypedCall("kubernetes", mode, $"show the resource use of {kind}{Where(ns)} on {connection}", timeout, SshArgv.KubeTop(kubectl, kind, ns), Scope: Scope(ns, clusterKind), Project: o => ProjectText("top", o, 48_000));
                    }
                    case "rollout_status":
                    {
                        Need(Unused(a.Container, a.Image, a.Replicas, a.Lines, a.ToRevision, a.AllNamespaces), "arguments");
                        var kind = Kind(SshArgv.KubeWorkloads); var ns = Ns(); var name = Name();
                        return new TypedCall("kubernetes", mode, $"check the rollout of {kind} {name} in namespace {ns} on {connection}", timeout, SshArgv.KubeRolloutStatus(kubectl, kind, ns, name), Scope: Scope(ns, false), Project: o => ProjectText("rollout_status", o, 8_000));
                    }
                    default: throw ToolException.Invalid("action");
                }
            case "kubernetes_update":
                Need(Unused(a.Container, a.Image, a.Lines, a.ToRevision, a.AllNamespaces), "arguments");
                switch (a.Action)
                {
                    case "rollout_restart":
                    {
                        Need(a.Replicas is null, "replicas");
                        var kind = Kind(SshArgv.KubeWorkloads); var ns = Ns(); var name = Name();
                        return new TypedCall("kubernetes", mode, $"restart {kind} {name} in namespace {ns} on {connection}", timeout, SshArgv.KubeRolloutRestart(kubectl, kind, ns, name), Scope: Scope(ns, false), Mutation: true, Project: o => ProjectChange("rollout_restart", o));
                    }
                    case "scale":
                    {
                        var kind = Kind(["deployments", "statefulsets"]); var ns = Ns(); var name = Name();
                        Need(a.Replicas is >= 0 and <= 50, "replicas");
                        return new TypedCall("kubernetes", mode, $"scale {kind} {name} in namespace {ns} to {a.Replicas} on {connection}", timeout, SshArgv.KubeScale(kubectl, kind, ns, name, a.Replicas!.Value), Scope: Scope(ns, false), Mutation: true, Project: o => ProjectChange("scale", o));
                    }
                    case "cordon" or "uncordon":
                    {
                        Need(Unused(a.Kind, a.Namespace, a.Replicas), "arguments");
                        var node = Name();
                        return new TypedCall("kubernetes", mode, $"{a.Action} node {node} on {connection}", timeout, SshArgv.KubeCordon(kubectl, a.Action == "cordon", node), Scope: Scope(null, true), Mutation: true, Project: o => ProjectChange(a.Action, o));
                    }
                    default: throw ToolException.Invalid("action");
                }
            case "kubernetes_write":
                Need(Unused(a.Lines, a.Replicas, a.AllNamespaces), "arguments");
                switch (a.Action)
                {
                    case "rollout_undo":
                    {
                        Need(Unused(a.Container, a.Image), "arguments");
                        Need(a.ToRevision is null or >= 1, "toRevision");
                        var kind = Kind(SshArgv.KubeWorkloads); var ns = Ns(); var name = Name();
                        return new TypedCall("kubernetes", mode, $"roll back {kind} {name} in namespace {ns}{(a.ToRevision is { } r ? " to revision " + r : "")} on {connection}", timeout, SshArgv.KubeRolloutUndo(kubectl, kind, ns, name, a.ToRevision), Scope: Scope(ns, false), Mutation: true, Project: o => ProjectChange("rollout_undo", o));
                    }
                    case "set_image":
                    {
                        Need(a.ToRevision is null, "toRevision");
                        var kind = Kind(SshArgv.KubeWorkloads); var ns = Ns(); var name = Name();
                        Need(SshArgv.IsKubeLabel(a.Container), "container"); Need(SshArgv.IsImageRef(a.Image), "image");
                        return new TypedCall("kubernetes", mode, $"set the image of container {a.Container} of {kind} {name} in namespace {ns} to {a.Image} on {connection}", timeout, SshArgv.KubeSetImage(kubectl, kind, ns, name, a.Container!, a.Image!), Scope: Scope(ns, false), Mutation: true, Project: o => ProjectChange("set_image", o));
                    }
                    default: throw ToolException.Invalid("action");
                }
            case "kubernetes_delete":
            {
                Need(Unused(a.Kind, a.Container, a.Image, a.Replicas, a.Lines, a.ToRevision, a.AllNamespaces), "arguments");
                Need(a.Action is "delete_pod" or "delete_job", "action");
                var kind = a.Action == "delete_pod" ? "pods" : "jobs"; var ns = Ns(); var name = Name();
                return new TypedCall("kubernetes", mode, $"delete {(kind == "pods" ? "pod" : "job")} {name} in namespace {ns} on {connection}", timeout, SshArgv.KubeDelete(kubectl, kind, ns, name), Scope: Scope(ns, false), Mutation: true, Project: o => ProjectChange(a.Action, o));
            }
            default: throw ToolException.Invalid("operation");
        }
    }

    private RuleCheck CheckTyped(string operation, JsonElement args, ConnectorContext ctx)
    {
        var c = Read(ctx.Config);
        var call = Plan(operation, args, c, ctx.Connection.Name);
        var runs = call.Argv is null ? "" : "  [" + (call.Argv.Privileged ? "as root through sudo: " : "") + Printable(SshCommandRules.Render(call.Argv.Display), 300) + "]";
        var via = Via(c, call.Class);
        var summary = Printable(call.Summary, 300) + runs + (via == "shell" ? "  (login shell)" : "  (strict)");
        // A class is carried out by the helper (strict mode) or, when the owner allowed it, through the login shell. Otherwise it is not available at all.
        if (via == "none") return RuleCheck.Blocked(summary, c.Mode == "strict" ? "this kind of request is not available on this connection" : "the owner has not allowed this kind of request through the login shell, and there is no helper on this connection");
        if (call.Floor is not null) return RuleCheck.Blocked(summary, call.Floor);
        // The owner's blocked-command patterns also cover what a typed request would run, and nothing overrides them.
        if (call.Argv is not null)
        {
            var text = SshCommandRules.Render(call.Argv.Display);
            foreach (var d in c.Deny ?? [])
                if (SshCommandRules.Matches(SshCommandRules.Compile(d), text, failureCountsAsMatch: true)) return RuleCheck.Blocked(summary, "matches a deny rule");
        }
        // "Allow everything" lifts the owner's lists of containers and namespaces and every class setting; it does not lift the two refusals above.
        if (c.AllowEverything) return RuleCheck.Listed(summary);
        if (call.Scope is not null) return RuleCheck.Blocked(summary, call.Scope);
        return call.Mode switch
        {
            AccessMode.Allow => RuleCheck.Listed(summary),
            AccessMode.Review => RuleCheck.Review(summary),
            _ => RuleCheck.Blocked(summary, $"{call.Class} is switched off for this kind of request on this connection"),
        };
    }

    // ---------------------------------------------------------------- execution

    private async Task<object> ExecuteTypedAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        // The verdict is worked out again from the saved settings, so a request that was approved under settings that have since changed is not run.
        if (CheckTyped(operation, args, ctx).Verdict == RuleVerdict.Blocked) throw new ToolException(ErrorCodes.PolicyDenied, "rule");
        var call = Plan(operation, args, c, ctx.Connection.Name);
        var endpoint = new SshEndpoint(IPAddress.Parse(c.Address), c.Port, c.Username, c.Fingerprint, c.Authentication);
        // A class the owner allowed through the login shell never reaches the helper code below.
        if (Via(c, call.Class) == "shell")
        {
            if (call.Class == "resources") return ProjectResources(await ReadResourcesThroughShellAsync(c, endpoint, ctx, call.Timeout, ct).ConfigureAwait(false));
            if (call.Class == "files") return await ExecuteFilesThroughShellAsync(operation, args, c, call, endpoint, ctx, ct).ConfigureAwait(false);
            if (call.Argv is null) throw new ToolException(ErrorCodes.CapabilityUnavailable);
            return call.Project!(await RunShellArgvAsync(c, endpoint, ctx, call.Argv, call.Timeout, call.Mutation, ct).ConfigureAwait(false));
        }
        if (call.Request is not null)
        {
            var result = await RunHelperAsync(c, endpoint, ctx, call.Request, call.Timeout, ct, call.Mutation, files: call.Class == "files").ConfigureAwait(false);
            return call.ProjectHelper!(result);
        }
        var output = await RunArgvAsync(c, endpoint, ctx, call.Argv!, call.Timeout, call.Mutation, ct).ConfigureAwait(false);
        return call.Project!(output);
    }

    /// <summary>
    /// Runs one fixed argument list through the helper. After the request has been sent a failure of a change is "outcome unknown", never a retry: the
    /// command may have run. A failure before anything was sent (host key, credential, helper missing) is reported as what it is.
    /// </summary>
    private async Task<CommandOutput> RunArgvAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, ArgvPlan plan, TimeSpan timeout, bool mutation, CancellationToken ct)
    {
        var argv = plan.Full;
        var seconds = (int)Math.Max(1, Math.Min(600, timeout.TotalSeconds - 1));
        // kubectl needs the account's own kubeconfig, which only a version 2 request can ask the helper for; everything else is an ordinary version 1 request.
        var word = plan.Kube
            ? Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new { v = 2, op = "exec", argv, timeoutSeconds = seconds, maxBytes = c.MaxOutputBytes, profile = "kube" }))
            : HelperWord(argv, seconds, c.MaxOutputBytes);
        if (word.Length > MaxRequestWord) throw ToolException.Invalid("arguments");
        var text = HelperCommand(c.Helper, word);
        SshCommandResult r;
        try { r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), text, timeout + TimeSpan.FromSeconds(5), c.MaxOutputBytes + 4096, ct).ConfigureAwait(false); }
        catch (ToolException e) when (mutation && e.Code is ErrorCodes.Timeout or ErrorCodes.TargetUnavailable) { throw new ToolException(ErrorCodes.OutcomeUnknown); }
        HelperAnswer h;
        try { h = plan.Kube ? ExecAnswer(ParseHelperTwo(r)) : ParseHelper(r); }
        catch (ToolException e) when (mutation && e.Code == ErrorCodes.ResponseRejected) { throw new ToolException(ErrorCodes.OutcomeUnknown); }
        if (h.TimedOut) throw new ToolException(mutation ? ErrorCodes.OutcomeUnknown : ErrorCodes.Timeout);
        var status = h.Status ?? (h.Signal is int s ? 128 + s : -1);
        return new CommandOutput(status, h.Stdout ?? "", h.Stderr ?? "", h.Truncated);
    }

    private sealed record ExecTwo(int? Status = null, int? Signal = null, string? Stdout = null, string? Stderr = null, bool Truncated = false, bool TimedOut = false);

    /// <summary>The result of a version 2 exec request, read as strictly as a version 1 answer.</summary>
    private static HelperAnswer ExecAnswer(JsonElement result)
    {
        ExecTwo? e;
        try { e = result.Deserialize<ExecTwo>(HelperOptions); }
        catch (Exception ex) when (ex is JsonException or ArgumentException or NotSupportedException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        if (e is null || (e.Status is null) == (e.Signal is null)) throw new ToolException(ErrorCodes.ResponseRejected);
        return new HelperAnswer(1, HelperAssets.Version, e.Status, e.Signal, e.Stdout, e.Stderr, e.Truncated, e.TimedOut);
    }

    private sealed record HelperTwo(int V, string Helper, bool? Ok = null, JsonElement? Result = null, string? Error = null);

    private static readonly JsonSerializerOptions HelperOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
    };

    /// <summary>Sends one version 2 request to the helper and returns its result object. Anything else it says is refused without being repeated.</summary>
    private async Task<JsonElement> RunHelperAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, object request, TimeSpan timeout, CancellationToken ct, bool mutation = false, bool files = false)
    {
        var word = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(request));
        if (word.Length > (files ? FsPolicy.MaxWord : MaxRequestWord)) throw ToolException.Invalid("arguments");
        var text = HelperCommand(c.Helper, word);
        SshCommandResult r;
        // Once a change has been sent, a failure to hear the answer does not say whether it was made. It is reported as unknown and never repeated.
        try { r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), text, timeout + TimeSpan.FromSeconds(5), 262144, ct).ConfigureAwait(false); }
        catch (ToolException e) when (mutation && e.Code is ErrorCodes.Timeout or ErrorCodes.TargetUnavailable) { throw new ToolException(ErrorCodes.OutcomeUnknown); }
        try { return ParseHelperTwo(r, files, mutation); }
        catch (ToolException e) when (mutation && e.Code == ErrorCodes.ResponseRejected) { throw new ToolException(ErrorCodes.OutcomeUnknown); }
    }

    private static JsonElement ParseHelperTwo(SshCommandResult r, bool files = false, bool mutation = false)
    {
        if (r.Truncated) throw new ToolException(ErrorCodes.ResponseRejected);
        if (r.ExitStatus is 126 or 127 && string.IsNullOrWhiteSpace(r.Stdout)) throw new ToolException(ErrorCodes.PreconditionFailed, "helper");
        HelperTwo? h;
        try { h = JsonSerializer.Deserialize<HelperTwo>(r.Stdout, HelperOptions); }
        catch (Exception e) when (e is JsonException or ArgumentException or NotSupportedException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        if (h is null || h.Helper is not { Length: > 0 and <= 32 }) throw new ToolException(ErrorCodes.ResponseRejected);
        // A helper from before version 2 refuses the request as a bad request. That is "update the helper", not a fault of the request.
        if (h.V == 1 && h.Error == "bad_request") throw new ToolException(ErrorCodes.PreconditionFailed, "helper");
        if (h.V != 2) throw new ToolException(ErrorCodes.ResponseRejected);
        if (h.Error is not null)
        {
            // A file operation's refusal is one of a closed list of codes; anything else is a helper this broker does not understand.
            if (files) throw FsPolicy.Map(h.Error, mutation);
            throw new ToolException(h.Error == "unsupported" ? ErrorCodes.CapabilityUnavailable : ErrorCodes.ResponseRejected);
        }
        if (h.Ok != true || h.Result is not { ValueKind: JsonValueKind.Object } result) throw new ToolException(ErrorCodes.ResponseRejected);
        return result;
    }

    // ---------------------------------------------------------------- the helper pin

    private sealed record Pin(string Reviewed, string? Version, string? Digest);
    private sealed record HelloResult(string? Sha256 = null, IReadOnlyList<string>? Operations = null);

    /// <summary>Asks the helper who it is and compares the answer with the helper this broker carries. A host that cannot answer is "older" or "unknown", never "matches".</summary>
    private async Task<Pin> HelperPinAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, CancellationToken ct)
    {
        try
        {
            var result = await RunHelperAsync(c, endpoint, ctx, new { v = 2, op = "hello" }, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            var hello = result.Deserialize<HelloResult>(HelperOptions);
            var digest = hello?.Sha256 is { Length: 64 } d && d.All(Uri.IsHexDigit) ? d.ToLowerInvariant() : null;
            return new Pin(HelperAssets.Compare(HelperAssets.Version, digest), HelperAssets.Version, digest);
        }
        catch (Exception e) when (e is ToolException { Code: ErrorCodes.PreconditionFailed or ErrorCodes.ResponseRejected or ErrorCodes.CapabilityUnavailable } or JsonException)
        {
            return new Pin("older", null, null);
        }
        catch (ToolException)
        {
            return new Pin("unknown", null, null);
        }
    }

    private static string PinReason(string reviewed) => reviewed switch
    {
        "older" => "the helper on the host is older than this broker's and does not know the typed operations. Install the current helper (the connection's Host setup tab has it).",
        "differs" => "the helper on the host is not the text this broker carries. Reinstall it from the Host setup tab, or check what changed before trusting it.",
        _ => "the helper's identity could not be checked just now. Test again.",
    };

    // ---------------------------------------------------------------- system resources

    private sealed record DiskRow(string? Mount, long? UsedBytes, long? TotalBytes);
    private sealed record NetRow(string? Interface, long? RxBytes, long? TxBytes);
    private sealed record ResourcesRow(double? CpuPercent = null, int? CpuCount = null, IReadOnlyList<double>? LoadAverage = null,
        long? MemoryTotalBytes = null, long? MemoryAvailableBytes = null, long? MemoryUsedBytes = null, long? SwapTotalBytes = null, long? SwapUsedBytes = null,
        IReadOnlyList<DiskRow>? Disks = null, IReadOnlyList<NetRow>? Network = null, long? UptimeSeconds = null, string? Kernel = null, long? SampledAt = null);

    private static long? Count(long? value) => value is >= 0 ? value : null;

    /// <summary>Only numbers and short names come back, each bounded. Target output is untrusted, so nothing is passed along as it arrived.</summary>
    private static object ProjectResources(JsonElement result)
    {
        ResourcesRow? row;
        try { row = result.Deserialize<ResourcesRow>(HelperOptions); }
        catch (Exception e) when (e is JsonException or ArgumentException or NotSupportedException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        if (row is null) throw new ToolException(ErrorCodes.ResponseRejected);
        return ProjectResources(row);
    }

    private static object ProjectResources(ResourcesRow row)
    {
        var cpu = row.CpuPercent is { } p && double.IsFinite(p) ? Math.Clamp(Math.Round(p, 1), 0, 100) : (double?)null;
        var load = row.LoadAverage is { Count: 3 } l && l.All(double.IsFinite) ? l.Select(x => Math.Round(Math.Max(0, x), 2)).ToArray() : null;
        double? Percent(long? used, long? total) => used is >= 0 && total is > 0 ? Math.Round(100.0 * used.Value / total.Value, 1) : null;
        var memTotal = Count(row.MemoryTotalBytes); var memUsed = Count(row.MemoryUsedBytes);
        var swapTotal = Count(row.SwapTotalBytes); var swapUsed = Count(row.SwapUsedBytes);
        return new
        {
            cpuPercent = cpu,
            cpuCount = row.CpuCount is > 0 and < 100000 ? row.CpuCount : null,
            loadAverage = load,
            memory = new { totalBytes = memTotal, availableBytes = Count(row.MemoryAvailableBytes), usedBytes = memUsed, usedPercent = Percent(memUsed, memTotal) },
            swap = new { totalBytes = swapTotal, usedBytes = swapUsed, usedPercent = Percent(swapUsed, swapTotal) },
            disks = (row.Disks ?? []).Take(32).Select(d => new { mount = TextSanitizer.Clean(d.Mount ?? "", 256), usedBytes = Count(d.UsedBytes), totalBytes = Count(d.TotalBytes), usedPercent = Percent(Count(d.UsedBytes), Count(d.TotalBytes)) }),
            network = (row.Network ?? []).Take(16).Select(n => new { @interface = TextSanitizer.Clean(n.Interface ?? "", 32), rxBytes = Count(n.RxBytes), txBytes = Count(n.TxBytes) }),
            uptimeSeconds = Count(row.UptimeSeconds),
            kernel = TextSanitizer.Clean(row.Kernel ?? "", 64),
            sampledAt = Count(row.SampledAt),
        };
    }

    // ---------------------------------------------------------------- what comes back from a command

    /// <summary>Text from a host with control and direction-changing characters removed, line breaks kept, cut to a length. It stays untrusted content.</summary>
    internal static string LogText(string? text, int max)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var sb = new StringBuilder(Math.Min(text.Length, max));
        foreach (var ch in text)
        {
            if (sb.Length >= max) break;
            if (ch is '\n' or '\t') { sb.Append(ch); continue; }
            if (ch == '\r') continue;
            if (char.IsControl(ch) || (int)ch is (>= 0x202A and <= 0x202E) or (>= 0x2066 and <= 0x2069) or 0x2028 or 0x2029 or 0xFEFF) continue;
            sb.Append(ch);
        }
        return sb.ToString();
    }

    private static object Failed(string action, CommandOutput o) =>
        new { action, ok = false, exitStatus = o.Status, error = TextSanitizer.Clean(o.Stderr.Length > 0 ? o.Stderr : o.Stdout, 1000), truncated = o.Truncated };

    private static object ProjectText(string action, CommandOutput o, int max, bool includeStderr = false)
    {
        if (o.Status != 0) return Failed(action, o);
        var text = includeStderr ? o.Stdout + o.Stderr : o.Stdout;
        var shown = LogText(text, max);
        return new { action, ok = true, exitStatus = 0, text = shown, truncated = o.Truncated || shown.Length < text.Length };
    }

    private static object ProjectChange(string action, CommandOutput o) =>
        new
        {
            action, ok = o.Status == 0, exitStatus = o.Status,
            message = o.Status == 0 ? null : TextSanitizer.Clean(o.Stderr.Length > 0 ? o.Stderr : o.Stdout, 1000),
            note = o.Status == 0 ? "Done. Check the result with the matching read before relying on it." : null,
        };

    private static string[] Fields(string line, int count) => line.Split('|', count);

    private static object ProjectUnits(CommandOutput o)
    {
        if (o.Status != 0) return Failed("list_units", o);
        var units = new List<object>();
        foreach (var line in o.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            // UNIT LOAD ACTIVE SUB DESCRIPTION, the first four without spaces. A leading status mark (a bullet or an asterisk) is dropped.
            var parts = line.Trim().TrimStart('●', '*').Trim().Split(' ', 5, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4 || !parts[0].EndsWith(".service", StringComparison.Ordinal)) continue;
            units.Add(new { unit = TextSanitizer.Clean(parts[0], 128), load = TextSanitizer.Clean(parts[1], 16), active = TextSanitizer.Clean(parts[2], 16), sub = TextSanitizer.Clean(parts[3], 32), description = parts.Length > 4 ? TextSanitizer.Clean(parts[4], 200) : "" });
            if (units.Count >= 500) break;
        }
        return new { action = "list_units", ok = true, exitStatus = 0, units, truncated = o.Truncated || units.Count >= 500 };
    }

    private static object ProjectUnitStatus(CommandOutput o)
    {
        if (o.Status != 0) return Failed("status", o);
        var allowed = new HashSet<string>(SshArgv.UnitProperties, StringComparer.Ordinal);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in o.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = line.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0) continue;
            var key = line[..eq];
            if (allowed.Contains(key)) values[key] = TextSanitizer.Clean(line[(eq + 1)..], 300);
        }
        return new { action = "status", ok = true, exitStatus = 0, properties = values };
    }

    private static bool Listed(string? names, IReadOnlyList<string>? only) =>
        only is null || (names ?? "").Split(',').Any(n => only.Contains(n.Trim(), StringComparer.Ordinal));

    private static object ProjectContainers(CommandOutput o, IReadOnlyList<string>? only)
    {
        if (o.Status != 0) return Failed("list_containers", o);
        var rows = new List<object>();
        foreach (var line in o.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var f = Fields(line, 6);
            if (f.Length < 6 || !Listed(f[1], only)) continue;
            rows.Add(new { id = TextSanitizer.Clean(f[0], 64), names = TextSanitizer.Clean(f[1], 256), image = TextSanitizer.Clean(f[2], 256), state = TextSanitizer.Clean(f[3], 32), status = TextSanitizer.Clean(f[4], 128), ports = TextSanitizer.Clean(f[5], 256) });
            if (rows.Count >= 500) break;
        }
        return new { action = "list_containers", ok = true, exitStatus = 0, containers = rows, onlyAllowedContainers = only is not null, truncated = o.Truncated };
    }

    private static object ProjectImages(CommandOutput o)
    {
        if (o.Status != 0) return Failed("list_images", o);
        var rows = new List<object>();
        foreach (var line in o.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var f = Fields(line, 5);
            if (f.Length < 5) continue;
            rows.Add(new { repository = TextSanitizer.Clean(f[0], 256), tag = TextSanitizer.Clean(f[1], 128), id = TextSanitizer.Clean(f[2], 64), size = TextSanitizer.Clean(f[3], 32), created = TextSanitizer.Clean(f[4], 64) });
            if (rows.Count >= 500) break;
        }
        return new { action = "list_images", ok = true, exitStatus = 0, images = rows, truncated = o.Truncated };
    }

    private static object ProjectStats(CommandOutput o, IReadOnlyList<string>? only)
    {
        if (o.Status != 0) return Failed("stats", o);
        var rows = new List<object>();
        foreach (var line in o.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var f = Fields(line, 7);
            if (f.Length < 7 || !Listed(f[0], only)) continue;
            rows.Add(new { name = TextSanitizer.Clean(f[0], 128), cpu = TextSanitizer.Clean(f[1], 16), memory = TextSanitizer.Clean(f[2], 64), memoryPercent = TextSanitizer.Clean(f[3], 16), network = TextSanitizer.Clean(f[4], 64), blockIo = TextSanitizer.Clean(f[5], 64), processes = TextSanitizer.Clean(f[6], 16) });
            if (rows.Count >= 500) break;
        }
        return new { action = "stats", ok = true, exitStatus = 0, containers = rows, onlyAllowedContainers = only is not null, truncated = o.Truncated };
    }

    private static object ProjectInspect(CommandOutput o)
    {
        if (o.Status != 0) return Failed("inspect", o);
        var f = Fields(o.Stdout.Trim(), 7);
        if (f.Length < 7) throw new ToolException(ErrorCodes.ResponseRejected);
        return new
        {
            action = "inspect", ok = true, exitStatus = 0, name = TextSanitizer.Clean(f[0].TrimStart('/'), 128), image = TextSanitizer.Clean(f[1], 256), state = TextSanitizer.Clean(f[2], 32), running = f[3].Trim() == "true",
            startedAt = TextSanitizer.Clean(f[4], 64), restartCount = TextSanitizer.Clean(f[5], 16), restartPolicy = TextSanitizer.Clean(f[6], 32),
        };
    }
}
