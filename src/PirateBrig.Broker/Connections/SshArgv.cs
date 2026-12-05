using System.Text.RegularExpressions;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// What the broker will run on a host for a typed systemd or Docker request (ADR 043): a fixed program, fixed options and the one validated word the agent
/// chose. The agent never supplies a program, an option or a template. Words that name something start with a letter or digit, so none can be read as an
/// option, and each is placed after "--" where the program supports it.
/// </summary>
internal sealed record ArgvPlan(IReadOnlyList<string> Display, bool Privileged, string Sudo)
{
    /// <summary>The words that are sent to the helper: the program alone, or the program behind "sudo -n --".</summary>
    public IReadOnlyList<string> Full => Privileged ? [Sudo, "-n", "--", .. Display] : Display;
}

internal static class SshArgv
{
    // ---------------------------------------------------------------- systemd

    private static readonly Regex UnitName = new(@"\A[A-Za-z0-9_][A-Za-z0-9:_.@-]{0,120}\.(service|timer|socket)\z", RegexOptions.CultureInvariant);

    /// <summary>The properties <c>systemctl show</c> is asked for. Nothing here can hold a secret; "Environment" is deliberately absent.</summary>
    internal static readonly string[] UnitProperties =
    [
        "Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID", "ExecMainStatus", "Result", "ActiveEnterTimestamp", "NRestarts",
    ];

    public static bool IsUnitName(string? unit) => unit is not null && UnitName.IsMatch(unit);

    /// <summary>
    /// Units a request may never stop, restart, disable or mask, whatever the settings say: the way in (sshd), the message bus, systemd's own services,
    /// the login and authorisation services, and this broker's own. A person can still do these on the host.
    /// </summary>
    public static bool IsProtectedUnit(string unit)
    {
        var name = unit[..unit.LastIndexOf('.')];
        var instance = name.IndexOf('@', StringComparison.Ordinal) is var at and >= 0 ? name[..at] : name;
        return instance is "ssh" or "sshd" or "dbus" or "dbus-broker" or "polkit" or "user" or "getty" or "serial-getty" or "sudo"
            || instance.StartsWith("systemd-", StringComparison.Ordinal) || instance.StartsWith("piratebrig", StringComparison.Ordinal);
    }

    public static ArgvPlan ListUnits(string systemctl) => new([systemctl, "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"], false, "");
    public static ArgvPlan ListTimers(string systemctl) => new([systemctl, "list-timers", "--all", "--no-pager", "--no-legend"], false, "");
    public static ArgvPlan UnitStatus(string systemctl, string unit) => new([systemctl, "show", "--no-pager", "--property=" + string.Join(',', UnitProperties), "--", unit], false, "");
    public static ArgvPlan UnitLogs(string journalctl, string unit, int lines) => new([journalctl, "--no-pager", "--output=short-iso", "-n", lines.ToString(System.Globalization.CultureInfo.InvariantCulture), "--unit=" + unit], false, "");

    public static string? SystemdVerb(string action) => action switch
    {
        "start" => "start", "stop" => "stop", "restart" => "restart", "reload" => "reload", "try_restart" => "try-restart",
        "enable" => "enable", "disable" => "disable", "mask" => "mask", "unmask" => "unmask", "daemon_reload" => "daemon-reload",
        _ => null,
    };

    /// <summary>A change to a unit. It needs the right to act as root, so it goes through <c>sudo -n</c>, which fails at once when the host has not allowed it.</summary>
    public static ArgvPlan SystemdChange(string sudo, string systemctl, string verb, string? unit) =>
        new(unit is null ? [systemctl, "--no-ask-password", verb] : [systemctl, "--no-ask-password", verb, "--", unit], true, sudo);

    // ---------------------------------------------------------------- Docker

    private static readonly Regex ContainerRef = new(@"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant);
    // repository[:tag][@sha256:digest], with an optional registry host (and port) in front. No scheme, no spaces, nothing that starts with "-".
    private static readonly Regex ImageRef = new(@"\A[a-z0-9][a-z0-9._-]{0,127}(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._-]{0,127}){0,5}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?\z", RegexOptions.CultureInvariant);

    public static bool IsContainerRef(string? name) => name is not null && ContainerRef.IsMatch(name);
    public static bool IsImageRef(string? image) => image is not null && image.Length <= 255 && ImageRef.IsMatch(image);

    internal const string PsFormat = "{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}";
    internal const string InspectFormat = "{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.State.Running}}|{{.State.StartedAt}}|{{.RestartCount}}|{{.HostConfig.RestartPolicy.Name}}";
    internal const string StatsFormat = "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}|{{.PIDs}}";
    internal const string ImagesFormat = "{{.Repository}}|{{.Tag}}|{{.ID}}|{{.Size}}|{{.CreatedSince}}";

    private static ArgvPlan Docker(string sudo, string docker, params string[] words) => new([docker, .. words], true, sudo);

    public static ArgvPlan DockerList(string sudo, string docker) => Docker(sudo, docker, "ps", "-a", "--no-trunc", "--format", PsFormat);
    public static ArgvPlan DockerInspect(string sudo, string docker, string container) => Docker(sudo, docker, "inspect", "--format", InspectFormat, "--", container);
    public static ArgvPlan DockerLogs(string sudo, string docker, string container, int lines) => Docker(sudo, docker, "logs", "--tail", lines.ToString(System.Globalization.CultureInfo.InvariantCulture), "--timestamps", "--", container);
    public static ArgvPlan DockerStats(string sudo, string docker) => Docker(sudo, docker, "stats", "--no-stream", "--format", StatsFormat);
    public static ArgvPlan DockerImages(string sudo, string docker) => Docker(sudo, docker, "images", "--format", ImagesFormat);

    /// <summary>start, stop, restart, pause, unpause. A stop or restart waits ten seconds for the program, then the engine ends it.</summary>
    public static ArgvPlan DockerUpdate(string sudo, string docker, string action, string container) => action switch
    {
        "start" => Docker(sudo, docker, "start", "--", container),
        "stop" => Docker(sudo, docker, "stop", "--time", "10", "--", container),
        "restart" => Docker(sudo, docker, "restart", "--time", "10", "--", container),
        "pause" => Docker(sudo, docker, "pause", "--", container),
        "unpause" => Docker(sudo, docker, "unpause", "--", container),
        _ => throw new ArgumentOutOfRangeException(nameof(action)),
    };

    public static ArgvPlan DockerPull(string sudo, string docker, string image) => Docker(sudo, docker, "pull", "--", image);
    public static ArgvPlan DockerRename(string sudo, string docker, string container, string newName) => Docker(sudo, docker, "rename", "--", container, newName);
    public static ArgvPlan DockerRestartPolicy(string sudo, string docker, string container, string policy) => Docker(sudo, docker, "update", "--restart", policy, "--", container);

    /// <summary>A container is removed only when it is not running and only itself: no force, no volumes. An image the same way.</summary>
    public static ArgvPlan DockerRemoveContainer(string sudo, string docker, string container) => Docker(sudo, docker, "rm", "--", container);
    public static ArgvPlan DockerRemoveImage(string sudo, string docker, string image) => Docker(sudo, docker, "rmi", "--", image);
}
