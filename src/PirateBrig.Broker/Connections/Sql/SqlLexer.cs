using System.Text;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections.Sql;

public enum Dialect { Postgres, MySql, SqlServer }

internal enum Tk { Word, Quoted, String, Number, Symbol, Param }

internal readonly record struct Token(Tk Kind, string Text, int Depth);

/// <summary>
/// A small, deliberately strict SQL reader. It does not understand SQL; it only separates the text into words, quoted names, strings, numbers,
/// parameters and symbols so that the rules can look at words without being fooled by what is inside a string or a comment.
/// It refuses, rather than guesses, anything whose meaning depends on server settings or on a rarely used feature:
///  - more than one statement (a single trailing semicolon is the only one allowed);
///  - a backslash anywhere (its meaning inside a string depends on a server setting), and "E" or Unicode-escape strings;
///  - executable comments (MySQL "/*!" and "/*+"), and anything but plain ASCII outside strings and quoted names;
///  - control characters, invisible and direction-changing characters anywhere;
///  - unbalanced brackets, unterminated strings and comments.
/// What it reports is used to judge a statement, and the engine's own plan is used to verify it before it runs.
/// </summary>
internal static class SqlLexer
{
    public const int MaxTokens = 5000;

    public static List<Token> Read(string sql, Dialect dialect)
    {
        var tokens = new List<Token>();
        var depth = 0;
        var i = 0;
        var ended = false;                  // after the one allowed semicolon only whitespace and comments may follow
        void Add(Tk kind, string text)
        {
            if (ended) throw ToolException.Invalid("sql");
            if (tokens.Count >= MaxTokens) throw ToolException.Invalid("sql");
            tokens.Add(new Token(kind, text, depth));
        }
        foreach (var ch in sql)
            if (ch == (char)92 || (ch < ' ' && ch is not ('\t' or '\n' or '\r')) || ch == 0x7f || (ch >= 0x80 && ch <= 0x9f) || ch == 0x2028 || ch == 0x2029 || (ch >= 0x200b && ch <= 0x200f) || ch == 0xfeff || ch == 0xad
                || (ch >= 0x202a && ch <= 0x202e) || (ch >= 0x2066 && ch <= 0x2069))
                throw ToolException.Invalid("sql");
        while (i < sql.Length)
        {
            var c = sql[i];
            if (char.IsWhiteSpace(c) && c < 0x80) { i++; continue; }
            if (c >= 0x80 && !char.IsWhiteSpace(c)) throw ToolException.Invalid("sql");   // outside strings and quoted names: ASCII only
            if (c >= 0x80) { i++; continue; }

            // ---- comments
            if (c == '-' && i + 1 < sql.Length && sql[i + 1] == '-')
            {
                // MySQL: "--" starts a comment only when followed by whitespace; otherwise it is two minus signs.
                if (dialect != Dialect.MySql || i + 2 >= sql.Length || char.IsWhiteSpace(sql[i + 2])) { var nl = sql.IndexOf('\n', i); i = nl < 0 ? sql.Length : nl + 1; continue; }
            }
            if (c == '#' && dialect == Dialect.MySql) { var nl = sql.IndexOf('\n', i); i = nl < 0 ? sql.Length : nl + 1; continue; }
            if (c == '/' && i + 1 < sql.Length && sql[i + 1] == '*')
            {
                if (dialect == Dialect.MySql && i + 2 < sql.Length && (sql[i + 2] is '!' or '+' || (sql[i + 2] == 'M' && i + 3 < sql.Length && sql[i + 3] == '!'))) throw ToolException.Invalid("sql");
                var level = 1;
                var j = i + 2;
                while (j < sql.Length && level > 0)
                {
                    if (sql[j] == '*' && j + 1 < sql.Length && sql[j + 1] == '/') { level--; j += 2; }
                    else if (dialect != Dialect.MySql && sql[j] == '/' && j + 1 < sql.Length && sql[j + 1] == '*') { level++; j += 2; }   // PostgreSQL and SQL Server nest
                    else j++;
                }
                if (level > 0) throw ToolException.Invalid("sql");
                i = j;
                continue;
            }

            // ---- strings and quoted names
            if (c == '\'')
            {
                // "E'...'" and "U&'...'" strings (and N'...' in MySQL is the same as plain) change how escapes read; E and U& are refused.
                if (i > 0 && dialect == Dialect.Postgres && (sql[i - 1] is 'E' or 'e') && (i < 2 || !IsWordChar(sql[i - 2], dialect))) throw ToolException.Invalid("sql");
                if (i > 1 && dialect == Dialect.Postgres && sql[i - 1] == '&' && (sql[i - 2] is 'U' or 'u')) throw ToolException.Invalid("sql");
                i = ReadQuoted(sql, i, '\'', out var text);
                Add(Tk.String, text);
                continue;
            }
            if (c == '"') { i = ReadQuoted(sql, i, '"', out var text); Add(Tk.Quoted, text.ToLowerInvariant()); continue; }
            if (c == '`' && dialect == Dialect.MySql) { i = ReadQuoted(sql, i, '`', out var text); Add(Tk.Quoted, text.ToLowerInvariant()); continue; }
            if (c == '[' && dialect == Dialect.SqlServer)
            {
                var j = i + 1;
                var sb = new StringBuilder();
                while (true)
                {
                    if (j >= sql.Length) throw ToolException.Invalid("sql");
                    if (sql[j] == ']') { if (j + 1 < sql.Length && sql[j + 1] == ']') { sb.Append(']'); j += 2; continue; } break; }
                    sb.Append(sql[j++]);
                }
                i = j + 1;
                Add(Tk.Quoted, sb.ToString().ToLowerInvariant());
                continue;
            }
            if (c == '$' && dialect == Dialect.Postgres)
            {
                var j = i + 1;
                if (j < sql.Length && char.IsAsciiDigit(sql[j])) { while (j < sql.Length && char.IsAsciiDigit(sql[j])) j++; Add(Tk.Param, sql[i..j]); i = j; continue; }
                while (j < sql.Length && (char.IsAsciiLetterOrDigit(sql[j]) || sql[j] == '_')) j++;
                if (j < sql.Length && sql[j] == '$')
                {
                    var tag = sql[i..(j + 1)];
                    var end = sql.IndexOf(tag, j + 1, StringComparison.Ordinal);
                    if (end < 0) throw ToolException.Invalid("sql");
                    Add(Tk.String, sql[(j + 1)..end]);
                    i = end + tag.Length;
                    continue;
                }
                throw ToolException.Invalid("sql");
            }

            // ---- numbers, words, parameters
            if (char.IsAsciiDigit(c) || (c == '.' && i + 1 < sql.Length && char.IsAsciiDigit(sql[i + 1])))
            {
                var j = i;
                while (j < sql.Length && (char.IsAsciiLetterOrDigit(sql[j]) || sql[j] == '.' || ((sql[j] is '+' or '-') && sql[j - 1] is 'e' or 'E' && j > i + 1))) j++;
                Add(Tk.Number, sql[i..j]);
                i = j;
                continue;
            }
            if (IsWordStart(c, dialect))
            {
                var j = i + 1;
                while (j < sql.Length && IsWordChar(sql[j], dialect)) j++;
                Add(Tk.Word, sql[i..j].ToLowerInvariant());
                i = j;
                continue;
            }
            if (c == '?' && dialect == Dialect.MySql) { Add(Tk.Param, "?"); i++; continue; }
            if (c == '@' && dialect == Dialect.SqlServer)
            {
                var j = i + 1;
                while (j < sql.Length && (sql[j] == '@' || IsWordChar(sql[j], dialect))) j++;
                Add(Tk.Param, sql[i..j].ToLowerInvariant());
                i = j;
                continue;
            }
            if (c == '@' && dialect == Dialect.MySql) { throw ToolException.Invalid("sql"); }   // user and system variables are not for agents
            if (c == ';')
            {
                if (tokens.Count == 0 || ended) throw ToolException.Invalid("sql");
                ended = true;
                i++;
                continue;
            }
            if (c is '(') depth++;
            if (c is ')') { depth--; if (depth < 0) throw ToolException.Invalid("sql"); }
            if (c is '[' or ']' or '{' or '}' && dialect != Dialect.Postgres) throw ToolException.Invalid("sql");
            if (c is '{' or '}') throw ToolException.Invalid("sql");
            if ("(),.*+-/%=<>!|&^~:[]?#@".IndexOf(c) < 0) throw ToolException.Invalid("sql");
            Add(Tk.Symbol, c.ToString());
            i++;
        }
        if (depth != 0 || tokens.Count == 0) throw ToolException.Invalid("sql");
        return tokens;
    }

    private static bool IsWordStart(char c, Dialect d) => char.IsAsciiLetter(c) || c == '_' || (d == Dialect.SqlServer && c == '#');
    private static bool IsWordChar(char c, Dialect d) => char.IsAsciiLetterOrDigit(c) || c == '_' || (c == '$' && d != Dialect.SqlServer) || (c == '#' && d == Dialect.SqlServer);

    private static int ReadQuoted(string sql, int start, char quote, out string text)
    {
        var sb = new StringBuilder();
        var j = start + 1;
        while (true)
        {
            if (j >= sql.Length) throw ToolException.Invalid("sql");
            if (sql[j] == quote)
            {
                if (j + 1 < sql.Length && sql[j + 1] == quote) { sb.Append(quote); j += 2; continue; }
                break;
            }
            sb.Append(sql[j++]);
        }
        text = sb.ToString();
        return j + 1;
    }
}

/// <summary>What the rules need to know about one statement.</summary>
internal sealed class SqlStatement
{
    public required string First { get; init; }
    public required HashSet<string> Words { get; init; }
    public required HashSet<string> Names { get; init; }                // every word and quoted name (lower-case), for the denied-table scan
    public required HashSet<string> Qualifiers { get; init; }           // names followed by a dot: "sys" in sys.objects
    public required List<string[]> Relations { get; init; }             // the tables the text names, as dotted chains split into parts
    public required List<string> Functions { get; init; }
    public required int Parameters { get; init; }
    public bool Has(string w) => Words.Contains(w);
}

internal static class SqlRules
{
    private static readonly HashSet<string> NotNames = new(StringComparer.Ordinal)
    {
        "select", "set", "values", "lateral", "where", "group", "order", "limit", "offset", "union", "intersect", "except", "having", "window", "fetch", "for", "on", "using", "join", "inner", "left", "right", "full", "outer", "cross", "natural",
        "returning", "with", "cascade", "restrict", "no", "action", "share", "nowait", "skip", "of", "default", "as", "if", "not", "exists", "only", "table", "unique", "partition", "tablesample", "output", "top", "straight_join", "option", "into", "from",
    };
    // Always refused, wherever they appear; and names refused only when used as a qualifier, because they are also plausible column names.
    private static readonly HashSet<string> SystemNames = new(StringComparer.Ordinal) { "information_schema", "pg_catalog", "pg_toast", "sysibm" };
    private static readonly HashSet<string> SystemQualifiers = new(StringComparer.Ordinal) { "mysql", "performance_schema", "sys", "master", "msdb", "tempdb", "model" };
    private static readonly string[] BadPrefixes = ["pg_", "xp_", "sp_", "fn_", "lo_", "dblink"];
    private static readonly HashSet<string> BadWords = new(StringComparer.Ordinal)
    {
        "sleep", "benchmark", "get_lock", "release_lock", "is_free_lock", "load_file", "set_config", "openrowset", "opendatasource", "openquery", "openjson_file", "waitfor", "shutdown", "kill", "outfile", "dumpfile", "xmlelement_file",
        "bulk", "sysobjects", "syscolumns", "sysusers", "syslogins", "sysdatabases", "textcopy", "writetext", "updatetext", "readtext", "load_extension", "current_setting", "txid_current", "nextval", "setval", "lastval", "dbms_lock",
    };
    private static readonly HashSet<string> ObjectTypes = new(StringComparer.Ordinal) { "table", "index", "view", "sequence" };
    private static readonly HashSet<string> Modifiers = new(StringComparer.Ordinal)
    {
        "unique", "temp", "temporary", "or", "replace", "global", "local", "unlogged", "concurrently", "clustered", "nonclustered", "materialized", "online", "if", "not", "exists", "fulltext", "spatial", "recursive", "algorithm", "definer", "sql", "security",
    };

    /// <summary>First words that start each operation, and words that may not appear anywhere in it.</summary>
    public static (string[] First, string[] Forbidden) For(string operation) => operation switch
    {
        "query" => (["select", "with"], ["insert", "update", "delete", "merge", "truncate", "create", "drop", "alter", "grant", "revoke", "copy", "call", "exec", "execute", "into"]),
        "execute" => (["insert", "update", "delete", "replace", "merge", "with"], ["create", "drop", "alter", "truncate", "grant", "revoke", "copy", "call", "exec", "execute"]),
        "schema" => (["create", "alter", "drop", "truncate"], ["grant", "revoke", "copy", "call", "exec", "execute"]),
        "tables" => ([], []),
        _ => throw ToolException.Invalid("operation"),
    };

    /// <summary>Reads the tokens into the facts the rules need. Throws <see cref="ToolException"/> (invalid_argument) for a statement it will not read.</summary>
    public static SqlStatement Analyze(string sql, Dialect dialect)
    {
        var t = SqlLexer.Read(sql, dialect);
        if (t[0].Kind != Tk.Word) throw ToolException.Invalid("sql");
        var words = new HashSet<string>(StringComparer.Ordinal);
        var names = new HashSet<string>(StringComparer.Ordinal);
        var functions = new List<string>();
        var relations = new List<string[]>();
        var ctes = new HashSet<string>(StringComparer.Ordinal);
        var parameters = 0;
        var first = t[0].Text;

        for (var i = 0; i < t.Count; i++)
        {
            var k = t[i];
            if (k.Kind == Tk.Param) parameters++;
            if (k.Kind == Tk.Word) { words.Add(k.Text); names.Add(k.Text); }
            else if (k.Kind == Tk.Quoted) names.Add(k.Text);
            if (k.Kind is Tk.Word or Tk.Quoted && i + 1 < t.Count && t[i + 1] is { Kind: Tk.Symbol, Text: "(" } && !(k.Kind == Tk.Word && NotNames.Contains(k.Text))) functions.Add(k.Text);
            // "name AS (" and "name (a, b) AS (" define a common table expression: not a table.
            if (k.Kind is Tk.Word or Tk.Quoted && i + 2 < t.Count && t[i + 1] is { Kind: Tk.Word, Text: "as" } && t[i + 2] is { Kind: Tk.Symbol, Text: "(" } && !NotNames.Contains(k.Text)) ctes.Add(k.Text);
        }

        // Relations: the name after FROM, JOIN, INTO, UPDATE, TABLE, ON (for an index), TRUNCATE, and each name after a comma in such a list.
        var objectKeyword = ObjectKeyword(t, first);
        for (var i = 0; i < t.Count; i++)
        {
            if (t[i].Kind != Tk.Word) continue;
            var w = t[i].Text;
            var take = w is "from" or "join" or "into" or "update" or "table" or "truncate" or "view" or "sequence" or "references" || (w == "on" && first == "create" && objectKeyword == "index" && t[i].Depth == 0 && NoEarlierOn(t, i));
            if (w == "update" && i > 0 && t[i - 1].Kind == Tk.Word && t[i - 1].Text is "for" or "on" or "do") take = false;
            if (!take) continue;
            var j = i + 1;
            var listed = w is "from" or "table" or "truncate" || (w == "update" && dialect == Dialect.MySql);
            while (true)
            {
                while (j < t.Count && t[j] is { Kind: Tk.Word, Text: "only" or "if" or "not" or "exists" or "lateral" or "table" }) j++;
                if (j >= t.Count || t[j].Kind is not (Tk.Word or Tk.Quoted) || (t[j].Kind == Tk.Word && NotNames.Contains(t[j].Text))) break;
                var chain = new List<string> { t[j].Text };
                j++;
                while (j + 1 < t.Count && t[j] is { Kind: Tk.Symbol, Text: "." } && t[j + 1].Kind is Tk.Word or Tk.Quoted) { chain.Add(t[j + 1].Text); j += 2; }
                var function = j < t.Count && t[j] is { Kind: Tk.Symbol, Text: "(" } && w is "from" or "join";
                if (!function && !ctes.Contains(chain[^1]) || (!function && chain.Count > 1)) relations.Add(chain.ToArray());
                // an alias
                if (j < t.Count && t[j] is { Kind: Tk.Word, Text: "as" }) j++;
                if (j < t.Count && t[j].Kind is Tk.Word or Tk.Quoted && !(t[j].Kind == Tk.Word && NotNames.Contains(t[j].Text)) && !(j + 1 < t.Count && t[j + 1] is { Kind: Tk.Symbol, Text: "." })) j++;
                if (function && j < t.Count && t[j] is { Kind: Tk.Symbol, Text: "(" }) break;
                if (listed && j < t.Count && t[j] is { Kind: Tk.Symbol, Text: "," } && t[j].Depth == t[i].Depth) { j++; continue; }
                break;
            }
        }
        var qualifiers = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i + 1 < t.Count; i++)
            if (t[i].Kind is Tk.Word or Tk.Quoted && t[i + 1] is { Kind: Tk.Symbol, Text: "." }) qualifiers.Add(t[i].Text);
        return new SqlStatement { First = first, Words = words, Names = names, Qualifiers = qualifiers, Relations = relations.DistinctBy(r => string.Join('.', r)).ToList(), Functions = functions, Parameters = parameters };
    }

    private static bool NoEarlierOn(List<Token> t, int at)
    {
        for (var i = 0; i < at; i++) if (t[i] is { Kind: Tk.Word, Text: "on" }) return false;
        return true;
    }

    /// <summary>For CREATE, ALTER and DROP: the kind of object (table, index, view, sequence), or "" for anything else.</summary>
    internal static string ObjectKeyword(List<Token> t, string first)
    {
        if (first is not ("create" or "alter" or "drop")) return "";
        for (var i = 1; i < t.Count; i++)
        {
            if (t[i].Kind != Tk.Word) return "";
            if (Modifiers.Contains(t[i].Text)) continue;
            return ObjectTypes.Contains(t[i].Text) ? t[i].Text : "";
        }
        return "";
    }

    /// <summary>Why a statement is refused for this operation outright, or null if it may be judged further.</summary>
    public static string? Refusal(SqlStatement s, string operation, string sql, Dialect dialect)
    {
        var (first, forbidden) = For(operation);
        if (!first.Contains(s.First)) return "this kind of statement is not allowed for this operation";
        foreach (var w in forbidden) if (s.Words.Contains(w)) return "this kind of statement is not allowed for this operation";
        if (operation == "schema")
        {
            var t = SqlLexer.Read(sql, dialect);
            if (s.First != "truncate" && ObjectKeyword(t, s.First) == "") return "only tables, indexes, views and sequences can be changed";
        }
        if (s.Qualifiers.Any(SystemQualifiers.Contains)) return "system objects and functions are not available";
        foreach (var n in s.Names)
        {
            if (SystemNames.Contains(n) || BadWords.Contains(n)) return "system objects and functions are not available";
            foreach (var p in BadPrefixes) if (n.StartsWith(p, StringComparison.Ordinal)) return "system objects and functions are not available";
        }
        return null;
    }

    // ---- allow and deny lists: entries are "table", "schema.table" or (allow only) "*"

    // A plan that does not name the schema (MySQL) is matched by table name alone, which is the stricter reading for a deny list and the looser one for an allow list.
    public static bool EntryMatchesRelation(string entry, string? schema, string name) => entry == name || (schema is null ? entry.EndsWith("." + name, StringComparison.Ordinal) : entry == schema + "." + name);

    /// <summary>The text names a denied table in any word position: any word or quoted name that equals a denied entry's table part.</summary>
    public static bool NamesDenied(SqlStatement s, IReadOnlyList<string> deny) => deny.Any(d => s.Names.Contains(d.Contains('.') ? d[(d.LastIndexOf('.') + 1)..] : d));

    public static bool RelationListed(string[] chain, IReadOnlyList<string> allow)
    {
        if (allow.Contains("*")) return true;
        var name = chain[^1];
        var schema = chain.Length > 1 ? chain[^2] : null;
        // An unqualified name may be in any schema, so an entry for "schema.table" that ends in the same table name is taken to cover it here;
        // the engine's plan decides precisely before anything runs.
        return allow.Any(a => EntryMatchesRelation(a, schema, name) || (schema is null && a.EndsWith("." + name, StringComparison.Ordinal)));
    }

    public static bool PlanRelationDenied(string? schema, string name, IReadOnlyList<string> deny) => deny.Any(d => EntryMatchesRelation(d, schema, name));
    public static bool PlanRelationListed(string? schema, string name, IReadOnlyList<string> allow) => allow.Contains("*") || allow.Any(a => EntryMatchesRelation(a, schema, name));
}
