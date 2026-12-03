using PirateBrig.Core;

namespace PirateBrig.UnitTests;

/// <summary>
/// In .NET a regular expression ending in "$" also matches just before a final line break, so "abc\n" passes "^[a-z]+$". Every
/// validator that guards an identifier, a host or a name must reject it; they end in "\z" instead.
/// </summary>
public class TrailingNewlineTests
{
    [Theory]
    [InlineData("abc\n")]
    [InlineData("abc\r\n")]
    [InlineData("abc\n\n")]
    public void Identifiers_with_a_trailing_line_break_are_refused(string value)
    {
        Assert.False(Check.IsId(value));
        Assert.Throws<ToolException>(() => Check.Id(value, "id"));
        Assert.Throws<ToolException>(() => Check.Tag(value, "tag"));
    }

    [Fact]
    public void Plain_identifiers_are_still_accepted()
    {
        Assert.True(Check.IsId("abc"));
        Assert.Equal("a-b_c.d", Check.Id("a-b_c.d", "id"));
        Assert.Equal("t1", Check.Tag("t1", "tag"));
        Assert.Equal("0123abcd-0123-0123-0123-0123456789ab", Check.Uuid("0123abcd-0123-0123-0123-0123456789ab", "u"));
    }

    [Fact]
    public void A_uuid_with_a_trailing_line_break_is_refused()
    {
        Assert.Throws<ToolException>(() => Check.Uuid("0123abcd-0123-0123-0123-0123456789ab\n", "u"));
    }

    [Theory]
    [InlineData("ssh.service\n")]
    [InlineData("nginx\n")]
    [InlineData("-x")]
    public void Unit_names_with_a_trailing_line_break_or_a_leading_dash_are_refused(string unit) => Assert.False(InventoryValidator.IsValidUnit(unit));

    [Fact]
    public void Unit_names_still_work() => Assert.True(InventoryValidator.IsValidUnit("ssh.service"));
}
