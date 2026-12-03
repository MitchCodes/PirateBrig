using PirateBrig.AppHost;

namespace PirateBrig.UnitTests;

/// <summary>The development host (ADR 037) starts only what was published outside the checkout, and says how to publish when nothing is there.</summary>
public class DevLayoutTests
{
    private static readonly string Repo = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "pb-repo"));
    private static readonly string Root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "pb-dev-root"));
    private static string Exe(string name) => OperatingSystem.IsWindows() ? name + ".exe" : name;
    private static string In(string folder, string program) => Path.Combine(Root, folder, Exe(program));

    private static Func<string, bool> Files(params string[] present) => p => present.Contains(p);

    [Fact]
    public void A_published_portal_is_found_and_the_optional_programs_are_reported_only_when_present()
    {
        var bare = DevLayout.Resolve(Root, Repo, false, exists: Files(In("portal", "piratebrig-portal")));
        Assert.Equal(In("portal", "piratebrig-portal"), bare.PortalExe);
        Assert.Null(bare.BrokerExe);
        Assert.Null(bare.GatewayExe);
        Assert.False(bare.OpenBrowser);

        var all = DevLayout.Resolve(Root, Repo, true, exists: Files(In("portal", "piratebrig-portal"), In("broker", "piratebrig-broker"), In("gateway", "piratebrig-gateway")));
        Assert.Equal(In("broker", "piratebrig-broker"), all.BrokerExe);
        Assert.Equal(In("gateway", "piratebrig-gateway"), all.GatewayExe);
        Assert.True(all.OpenBrowser);
    }

    [Fact]
    public void Nothing_published_is_refused_with_the_command_that_publishes()
    {
        var e = Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(Root, Repo, false, exists: Files()));
        Assert.Contains("scripts/publish.ps1", e.Message);
        Assert.Contains(Root, e.Message);
    }

    [Fact]
    public void With_automatic_publishing_an_empty_folder_plans_the_publish_script_instead_of_stopping()
    {
        var script = Path.Combine(Repo, "scripts", "publish.ps1");
        var plan = DevLayout.Resolve(Root, Repo, false, autoPublish: true, exists: Files(script));
        Assert.True(plan.NeedsPublish);
        Assert.Equal(script, plan.PublishScript);
        Assert.Equal(In("portal", "piratebrig-portal"), plan.PortalExe);
        Assert.Equal(5174, plan.PortalPort);

        // Already published: nothing to do. No script (the AppHost was moved out of its checkout): the old refusal. Not asked for: the refusal.
        Assert.False(DevLayout.Resolve(Root, Repo, false, autoPublish: true, exists: Files(script, In("portal", "piratebrig-portal"))).NeedsPublish);
        Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(Root, Repo, false, autoPublish: true, exists: Files()));
        Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(Root, null, false, autoPublish: true, exists: Files(script)));
        Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(Root, Repo, false, autoPublish: false, exists: Files(script)));
    }

    [Fact]
    public void Automatic_publishing_never_publishes_into_the_checkout()
    {
        var script = Path.Combine(Repo, "scripts", "publish.ps1");
        Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(Path.Combine(Repo, "out"), Repo, false, autoPublish: true, exists: Files(script)));
    }

    [Fact]
    public void An_install_folder_inside_the_checkout_is_refused_even_when_something_is_published_there()
    {
        var inside = Path.Combine(Repo, "devroot");
        var portal = Path.Combine(inside, "portal", Exe("piratebrig-portal"));
        var e = Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(inside, Repo, false, exists: Files(portal)));
        Assert.Contains("inside the repository", e.Message);
        // The checkout itself, and a folder reached through a parent segment, count as inside; a sibling whose name only starts the same does not.
        Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(Repo, Repo, false, exists: Files()));
        Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(Path.Combine(Repo, "a", "..", "b"), Repo, false, exists: Files()));
        Assert.False(DevLayout.IsInside(Repo + "-copy", Repo));
        if (OperatingSystem.IsWindows()) Assert.True(DevLayout.IsInside(inside.ToUpperInvariant(), Repo));
    }

    [Fact]
    public void Without_a_setting_the_root_is_per_user_and_outside_any_checkout()
    {
        Assert.EndsWith(Path.Combine("PirateBrig", "dev"), DevLayout.DefaultRoot());
        var e = Assert.Throws<DevLayoutException>(() => DevLayout.Resolve(null, Repo, false, exists: Files()));
        Assert.Contains(DevLayout.DefaultRoot(), e.Message);
        Assert.Throws<DevLayoutException>(() => DevLayout.Resolve("  ", Repo, false, exists: Files()));
    }

    [Theory]
    [InlineData(null, 5174)]
    [InlineData("", 5174)]
    [InlineData("{}", 5174)]
    [InlineData("{\"port\": 5200}", 5200)]
    [InlineData("﻿{\"port\": 6001, \"mode\": \"local\"}", 6001)]
    [InlineData("{\"port\": 80}", 5174)]
    [InlineData("{\"port\": 70000}", 5174)]
    [InlineData("{\"port\": \"5200\"}", 5174)]
    [InlineData("not json", 5174)]
    [InlineData("[1,2]", 5174)]
    public void The_portal_port_is_read_the_way_the_portal_reads_it(string? json, int expected) =>
        Assert.Equal(expected, DevLayout.ReadPortalPort(json));

    [Fact]
    public void The_port_comes_from_portal_json_beside_the_program()
    {
        var portal = In("portal", "piratebrig-portal");
        var json = Path.Combine(Root, "portal", "portal.json");
        var layout = DevLayout.Resolve(Root, Repo, false, exists: Files(portal), readText: p => p == json ? "{\"port\": 5299}" : null);
        Assert.Equal(5299, layout.PortalPort);
    }

    [Fact]
    public void The_checkout_is_found_by_its_solution_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), "pb-find-" + Guid.NewGuid().ToString("N"));
        var deep = Path.Combine(dir, "src", "PirateBrig.AppHost", "bin", "Debug");
        Directory.CreateDirectory(deep);
        try
        {
            Assert.Null(DevLayout.FindRepository(deep));
            File.WriteAllText(Path.Combine(dir, "PirateBrig.slnx"), "<Solution />");
            Assert.Equal(dir, DevLayout.FindRepository(deep));
        }
        finally { Directory.Delete(dir, true); }
    }
}
