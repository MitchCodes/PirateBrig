namespace PirateBrig.IntegrationTests;

/// <summary>
/// The install scripts and service definitions are run by the owner on a server, never by tests. What can be
/// checked here is that they parse and that the protections they are supposed to carry are present.
/// </summary>
public class DeployFilesTests
{
    private static readonly string Root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
    private static string Read(params string[] parts) => File.ReadAllText(Path.Combine([Root, .. parts]));

    [Theory]
    [InlineData("piratebrig-broker.service", "piratebrig-broker")]
    [InlineData("piratebrig-portal.service", "piratebrig-portal")]
    [InlineData("piratebrig-gateway.service", "piratebrig-gateway")]
    public void Each_service_runs_as_its_own_unprivileged_account_with_the_hardening_lines(string file, string account)
    {
        var unit = Read("deploy", "linux", file);
        var lines = unit.Split('\n', StringSplitOptions.TrimEntries).ToHashSet();
        Assert.Contains("User=" + account, lines);
        Assert.Contains("Group=" + account, lines);
        foreach (var required in new[]
        {
            "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "CapabilityBoundingSet=",
            "RestrictSUIDSGID=yes", "RestrictNamespaces=yes", "LockPersonality=yes", "SystemCallFilter=@system-service", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        })
            Assert.Contains(required, lines);
        Assert.DoesNotContain(lines, l => l.StartsWith("User=root", StringComparison.Ordinal));
        // The .NET runtime generates code at run time; this setting would stop it from starting.
        Assert.DoesNotContain("MemoryDenyWriteExecute=yes", lines);
        // No secret or policy arrives through the environment.
        Assert.DoesNotContain(lines, l => l.StartsWith("EnvironmentFile=", StringComparison.Ordinal));
        Assert.All(lines.Where(l => l.StartsWith("Environment=", StringComparison.Ordinal)), l => Assert.Equal("Environment=DOTNET_EnableDiagnostics=0", l));
    }

    [Fact]
    public void Only_the_broker_can_reach_its_store_and_the_portal_is_confined_to_this_machine()
    {
        var broker = Read("deploy", "linux", "piratebrig-broker.service");
        Assert.Contains("StateDirectoryMode=0700", broker);
        Assert.Contains("ReadWritePaths=/var/lib/piratebrig", broker);
        Assert.Contains("UMask=0077", broker);

        var portal = Read("deploy", "linux", "piratebrig-portal.service");
        Assert.Contains("IPAddressDeny=any", portal);
        Assert.Contains("IPAddressAllow=localhost", portal);
        Assert.DoesNotContain("ReadWritePaths", portal);

        var gateway = Read("deploy", "linux", "piratebrig-gateway.service");
        Assert.Contains("InaccessiblePaths=/var/lib/piratebrig", gateway);
        Assert.DoesNotContain("ReadWritePaths", gateway);
    }

    [Fact]
    public void The_linux_installer_separates_the_accounts_and_confines_the_ssh_agent_account()
    {
        var script = Read("deploy", "linux", "install.sh");
        Assert.StartsWith("#!/usr/bin/env bash", script);
        Assert.DoesNotContain("\r", script); // a carriage return would break it on the server
        Assert.Contains("set -euo pipefail", script);

        // A separated installation: never single-account, and the three roles are three different accounts.
        Assert.Contains("\"SingleAccountMode\": false", script);
        Assert.Contains("\"AgentIdentities\": [\"uid:$agent_uid\"]", script);
        Assert.Contains("\"AdminIdentities\": [\"uid:$portal_uid\", \"uid:$admin_uid\"]", script);
        Assert.Contains("use an ordinary login as --admin-user, not root", script);

        // State is private to the broker, and the key is kept apart from the store.
        Assert.Contains("install -d -o piratebrig-broker -g piratebrig-broker -m 0700 /var/lib/piratebrig /var/lib/piratebrig/data /var/lib/piratebrig/keys", script);
        Assert.Contains("\"KeyFile\": \"/var/lib/piratebrig/keys/credential.key\"", script);
        Assert.Contains("\"DataDirectory\": \"/var/lib/piratebrig/data\"", script);
        // Programs are owned by root, so no service account can replace them.
        Assert.Contains("chown -R root:root", script);

        // The agent account can run the adapter and nothing else.
        foreach (var line in new[] { "Match User piratebrig-agent", "ForceCommand /opt/piratebrig/mcp/piratebrig-mcp", "PasswordAuthentication no", "PermitTTY no", "AllowTcpForwarding no", "AllowAgentForwarding no", "PermitTunnel no" })
            Assert.Contains(line, script);
        Assert.Contains("passwd -l piratebrig-agent", script);
        Assert.Contains("sshd -t", script);

        // Clients are told which account must own the socket they connect to.
        Assert.Contains("\"expectedBrokerIdentity\": \"uid:%s\"", script);
        // Nothing starts and nothing is exposed unless asked for.
        Assert.Contains("if [ \"$start\" = \"yes\" ]; then", script);
        Assert.DoesNotContain("ufw ", script);
        Assert.DoesNotContain("firewall-cmd", script);
        Assert.DoesNotContain("curl ", script);
        Assert.DoesNotContain("wget ", script);
    }

    [Fact]
    public void The_windows_installer_uses_separate_virtual_accounts_and_says_it_is_unverified()
    {
        var path = Path.Combine(Root, "deploy", "windows", "Install-PirateBrigServer.ps1");
        var script = File.ReadAllText(path);
        Assert.Contains("#Requires -RunAsAdministrator", script);
        Assert.Contains("SingleAccountMode = $false", script);
        Assert.Contains("obj= \"NT SERVICE\\$name\"", script);
        Assert.Contains("/inheritance:r", script);
        Assert.Contains("expectedBrokerSid = $brokerSid", script);
        Assert.Contains("NOT VERIFIED", script);
        // The agent account's password is random and thrown away; it is never printed or stored.
        Assert.DoesNotContain("Write-Host $secure", script);
        Assert.DoesNotContain("New-NetFirewallRule", script);
        Assert.DoesNotContain("Invoke-WebRequest", script);
    }
}
