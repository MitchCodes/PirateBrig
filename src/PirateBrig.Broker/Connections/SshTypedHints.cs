using System.Text.Json;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// Names the typed SSH operation that does the same job as a command an agent sent to <c>ssh_exec</c>. It only helps an agent
/// choose a better tool: it never runs, allows or approves anything, and a command it does not recognise gets no hint.
/// The command is read as words and never executed, parsed as shell or sent anywhere.
/// </summary>
internal static class SshTypedHints
{
    /// <summary>The typed operation (and its action, where it has one) for a command, or null when none fits.</summary>
    public static (string Operation, string? Action)? For(JsonElement args)
    {
        var words = Words(args);
        // sudo only changes who runs the command, not what it is.
        var i = 0;
        if (i < words.Count && Base(words[i]) == "sudo")
        {
            i++;
            while (i < words.Count && words[i].StartsWith('-')) i++;
        }
        if (i >= words.Count) return null;
        var program = Base(words[i]);
        var rest = words.Skip(i + 1).Where(w => !w.StartsWith('-')).Take(3).ToList();
        string? first = rest.Count > 0 ? rest[0] : null, second = rest.Count > 1 ? rest[1] : null;

        return program switch
        {
            "docker" => Docker(first, second),
            "systemctl" => first switch
            {
                "status" or "is-active" or "is-enabled" or "is-failed" or "show" => ("systemd_read", "status"),
                "list-units" => ("systemd_read", "list_units"),
                "list-timers" => ("systemd_read", "list_timers"),
                "start" or "stop" or "restart" or "reload" or "try-restart" => ("systemd_update", first.Replace('-', '_')),
                "enable" or "disable" or "mask" or "unmask" or "daemon-reload" => ("systemd_write", first.Replace('-', '_')),
                _ => null,
            },
            "journalctl" => ("systemd_read", "logs"),
            "kubectl" => Kubectl(first, second),
            "uptime" or "free" or "df" or "vmstat" or "top" => ("system_resources", null),
            "ls" => ("fs_read", "list"),
            "cat" or "head" or "tail" => ("fs_read", "read"),
            "stat" => ("fs_read", "stat"),
            "mkdir" => ("fs_create", "create_directory"),
            "touch" => ("fs_create", "create_file"),
            "rm" or "rmdir" => ("fs_delete", null),
            "mv" => ("fs_modify", "rename"),
            "chmod" => ("fs_modify", "chmod"),
            _ => null,
        };
    }

    private static (string, string?)? Docker(string? first, string? second)
    {
        // docker container ls, docker image ls and the like.
        if (first is "container" or "image") return first switch
        {
            "container" when second is "ls" or "list" or "ps" => ("docker_read", "list_containers"),
            "container" when second is "inspect" => ("docker_read", "inspect"),
            "container" when second is "logs" => ("docker_read", "logs"),
            "container" when second is "stats" => ("docker_read", "stats"),
            "container" when second is "start" or "stop" or "restart" or "pause" or "unpause" => ("docker_update", second),
            "container" when second is "rm" => ("docker_delete", "remove_container"),
            "image" when second is "ls" or "list" => ("docker_read", "list_images"),
            "image" when second is "pull" => ("docker_write", "pull"),
            "image" when second is "rm" => ("docker_delete", "remove_image"),
            _ => null,
        };
        return first switch
        {
            "ps" => ("docker_read", "list_containers"),
            "images" => ("docker_read", "list_images"),
            "inspect" => ("docker_read", "inspect"),
            "logs" => ("docker_read", "logs"),
            "stats" => ("docker_read", "stats"),
            "start" or "stop" or "restart" or "pause" or "unpause" => ("docker_update", first),
            "pull" => ("docker_write", "pull"),
            "rename" => ("docker_write", "rename"),
            "update" => ("docker_write", "set_restart_policy"),
            "rm" => ("docker_delete", "remove_container"),
            "rmi" => ("docker_delete", "remove_image"),
            _ => null,
        };
    }

    private static (string, string?)? Kubectl(string? first, string? second) => first switch
    {
        "get" => ("kubernetes_read", "get"),
        "describe" => ("kubernetes_read", "describe"),
        "logs" => ("kubernetes_read", "logs"),
        "top" => ("kubernetes_read", "top"),
        "rollout" when second is "status" => ("kubernetes_read", "rollout_status"),
        "rollout" when second is "restart" => ("kubernetes_update", "rollout_restart"),
        "rollout" when second is "undo" => ("kubernetes_write", "rollout_undo"),
        "scale" => ("kubernetes_update", "scale"),
        "cordon" or "uncordon" => ("kubernetes_update", first),
        "set" when second is "image" => ("kubernetes_write", "set_image"),
        "delete" when second is "pod" or "pods" => ("kubernetes_delete", "delete_pod"),
        "delete" when second is "job" or "jobs" => ("kubernetes_delete", "delete_job"),
        _ => null,
    };

    /// <summary>The words of the command: the argv array as sent, or the first words of raw shell text split at spaces. Nothing here is interpreted.</summary>
    private static List<string> Words(JsonElement args)
    {
        var words = new List<string>();
        if (args.ValueKind != JsonValueKind.Object) return words;
        if (args.TryGetProperty("argv", out var argv) && argv.ValueKind == JsonValueKind.Array)
        {
            foreach (var w in argv.EnumerateArray())
                if (w.ValueKind == JsonValueKind.String && w.GetString() is { } s) words.Add(s);
        }
        else if (args.TryGetProperty("shell", out var shell) && shell.ValueKind == JsonValueKind.String && shell.GetString() is { } text)
        {
            words.AddRange(text.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).Take(12));
        }
        return words;
    }

    private static string Base(string word)
    {
        var slash = word.LastIndexOf('/');
        return slash >= 0 ? word[(slash + 1)..] : word;
    }
}
