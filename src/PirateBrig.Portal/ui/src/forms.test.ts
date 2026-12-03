import { describe, expect, it } from "vitest";
import { FORMS, configFromValues, defaultValues, missing, secretFromValues, valuesFromConfig } from "./forms";
import { EMPTY_SSH, readOAuthReturn, sshConfig, sshFormFrom } from "./api";

// The broker's own configuration records, as source text. The forms must only name fields the broker knows:
// a misspelt key would otherwise be dropped or refused only when somebody tried the form.
const sources = import.meta.glob("../../../PirateBrig.Broker/Connections/**/*.cs", { query: "?raw", import: "default", eager: true }) as Record<string, string>;

function brokerKeys(file: string): Set<string> {
  const text = Object.entries(sources).find(([p]) => p.endsWith("/" + file))?.[1];
  expect(text, file + " is found").toBeTruthy();
  const m = text!.match(/record Config\(([\s\S]*?)\)\s*(?:;|:)/);
  expect(m, file + " has a Config record").toBeTruthy();
  return new Set([...m![1].matchAll(/(\w+)\s*(?:=|,|$)/g)].map(x => x[1][0].toLowerCase() + x[1].slice(1)));
}

const FILES: Record<string, string> = {
  directory: "DirectoryConnector.cs", sqlite: "SqliteConnector.cs", git: "GitConnector.cs", smtp: "SmtpConnector.cs", github: "GitHubConnector.cs",
  slack: "SlackConnector.cs", discord: "DiscordConnector.cs", pinecone: "PineconeConnector.cs", gmail: "GmailConnector.cs", gdrive: "DriveConnector.cs",
  docker: "DockerConnector.cs", kubernetes: "KubernetesConnector.cs", mongodb: "MongoConnector.cs", postgres: "SqlConnectorBase.cs", mysql: "SqlConnectorBase.cs", sqlserver: "SqlConnectorBase.cs",
};

describe("form specifications", () => {
  it("has a form for every type that is set up through a configuration document today", () => {
    expect(Object.keys(FORMS).sort()).toEqual(Object.keys(FILES).sort());
  });

  for (const [type, file] of Object.entries(FILES)) {
    it(`${type}: every field is a setting the broker's ${file} reads`, () => {
      const known = brokerKeys(file);
      expect(known.size).toBeGreaterThan(2);
      const unknown = FORMS[type].fields.map(f => f.key).filter(k => !known.has(k));
      expect(unknown).toEqual([]);
    });
  }

  it("never lets a form for a connector that stores a secret skip asking for it", () => {
    for (const t of ["github", "slack", "discord", "pinecone", "kubernetes", "postgres", "mysql", "sqlserver", "mongodb", "gmail", "gdrive"]) {
      expect(FORMS[t].secret, t).toBeTruthy();
      expect(FORMS[t].secret!.optional, t).toBeFalsy();
    }
  });
});

describe("configuration from field values", () => {
  it("leaves empty text, number and list fields out so the connector's own defaults apply", () => {
    const spec = FORMS.directory;
    const v = defaultValues(spec);
    expect(configFromValues(spec, v)).toEqual({});
    v.root = "  /srv/notes  ";
    v.allow = "docs/**\n\n  *.md \n";
    v.maxReadBytes = "2048";
    expect(configFromValues(spec, v)).toEqual({ root: "/srv/notes", allow: ["docs/**", "*.md"], maxReadBytes: 2048 });
  });

  it("writes one object per line for records, with a flag word", () => {
    const spec = FORMS.docker;
    const v = defaultValues(spec);
    v.endpoint = "unix:///var/run/docker.sock";
    v.mounts = "/srv/data rw\n/srv/ro";
    const config = configFromValues(spec, v);
    expect(config.mounts).toEqual([{ path: "/srv/data", writable: true }, { path: "/srv/ro", writable: false }]);
    expect(valuesFromConfig(spec, config).values.mounts).toBe("/srv/data rw\n/srv/ro");
  });

  it("carries choices, ticks and permission lists", () => {
    const spec = FORMS.gmail;
    const v = defaultValues(spec);
    expect(configFromValues(spec, v)).toEqual({ permissions: ["read"] });
    v.permissions = ["read", "send"];
    v.allowRecipients = "*@example.test";
    v.maxPerHour = "5";
    expect(configFromValues(spec, v)).toEqual({ permissions: ["read", "send"], allowRecipients: ["*@example.test"], maxPerHour: 5 });
    const smtp = defaultValues(FORMS.smtp);
    expect(configFromValues(FORMS.smtp, smtp)).toEqual({ security: "starttls" });
  });

  it("round-trips a stored configuration and keeps settings the form has no field for", () => {
    const stored = { root: "/srv/notes", allow: ["docs/**"], deny: [], futureSetting: { a: 1 }, extraList: ["x"] };
    const { values, extra } = valuesFromConfig(FORMS.directory, stored);
    expect(values.root).toBe("/srv/notes");
    expect(values.allow).toBe("docs/**");
    expect(extra).toEqual({ futureSetting: { a: 1 }, extraList: ["x"] });
    expect(configFromValues(FORMS.directory, values, extra)).toEqual({ root: "/srv/notes", allow: ["docs/**"], futureSetting: { a: 1 }, extraList: ["x"] });
  });

  it("keeps an emptied list that was stored, so an edit can clear it", () => {
    const { values, extra } = valuesFromConfig(FORMS.directory, { root: "/r", allow: ["a"], futureList: [] });
    values.allow = "";
    // The list the form owns is cleared; an unknown stored value is untouched.
    expect(configFromValues(FORMS.directory, values, extra)).toEqual({ root: "/r", futureList: [] });
  });
});

describe("the secret", () => {
  it("is a single string for a token and absent when nothing was typed, so an edit keeps the stored one", () => {
    expect(secretFromValues(FORMS.github, {})).toBeUndefined();
    expect(secretFromValues(FORMS.github, { secret: "   " })).toBeUndefined();
    expect(secretFromValues(FORMS.github, { secret: " github_pat_synthetic " })).toBe("github_pat_synthetic");
  });

  it("is a JSON object for connectors that need several parts, leaving out empty optional ones", () => {
    expect(secretFromValues(FORMS.kubernetes, { token: "tok-synthetic", ca: "" })).toBe(JSON.stringify({ token: "tok-synthetic" }));
    expect(JSON.parse(secretFromValues(FORMS.postgres, { password: "pw-synthetic", ca: "-----BEGIN CERTIFICATE-----x" })!)).toEqual({ password: "pw-synthetic", ca: "-----BEGIN CERTIFICATE-----x" });
    expect(JSON.parse(secretFromValues(FORMS.gmail, { clientId: "id.example", clientSecret: "s" })!)).toEqual({ clientId: "id.example", clientSecret: "s" });
    expect(secretFromValues(FORMS.directory, { secret: "ignored" })).toBeUndefined();
  });
});

describe("what blocks a form", () => {
  it("names the first missing required field, and the secret only when creating", () => {
    const v = defaultValues(FORMS.github);
    expect(missing(FORMS.github, v, {}, false)).toBe("Access token is needed");
    expect(missing(FORMS.github, v, { secret: "t" }, false)).toBeNull();
    expect(missing(FORMS.github, v, {}, true)).toBeNull();

    const d = defaultValues(FORMS.directory);
    expect(missing(FORMS.directory, d, {}, false)).toBe("Folder is needed");
    d.root = "/srv";
    expect(missing(FORMS.directory, d, {}, false)).toBeNull();

    const p = defaultValues(FORMS.postgres);
    Object.assign(p, { host: "h", database: "d", username: "u" });
    expect(missing(FORMS.postgres, p, { ca: "pem" }, false)).toBe("Password is needed");
    expect(missing(FORMS.postgres, p, { password: "x" }, false)).toBeNull();
  });

  it("asks for all three Docker TLS parts or none", () => {
    const v = defaultValues(FORMS.docker);
    v.endpoint = "tcp://h:2376";
    expect(missing(FORMS.docker, v, {}, false)).toBeNull();
    expect(missing(FORMS.docker, v, { ca: "pem" }, false)).toMatch(/together, or none/);
    expect(missing(FORMS.docker, v, { ca: "a", cert: "b", key: "c" }, false)).toBeNull();
  });
});

describe("SSH strict mode in the form", () => {
  const filled = { ...EMPTY_SSH, address: "192.0.2.1", username: "brig", fingerprint: "SHA256:" + "A".repeat(43) };

  it("sends no mode or helper for a standard connection, so its document is unchanged", () => {
    expect(Object.keys(sshConfig(filled))).toEqual(["address", "port", "username", "fingerprint", "authentication", "allow", "deny", "acknowledgeRisky"]);
  });

  it("sends the mode and the helper path for a strict one, falling back to the standard path", () => {
    expect(sshConfig({ ...filled, mode: "strict" })).toMatchObject({ mode: "strict", helper: "/usr/local/sbin/piratebrig-exec" });
    expect(sshConfig({ ...filled, mode: "strict", helper: " /opt/pb/exec " })).toMatchObject({ mode: "strict", helper: "/opt/pb/exec" });
    expect(sshFormFrom({ ...sshConfig({ ...filled, mode: "strict", helper: "/opt/pb/exec" }) })).toMatchObject({ mode: "strict", helper: "/opt/pb/exec" });
    expect(sshFormFrom({}).mode).toBe("standard");
  });
});

describe("returning from Google", () => {
  it("reads the one-time state and code on the callback path and nowhere else", () => {
    expect(readOAuthReturn({ pathname: "/oauth/callback", search: "?state=s1&code=c1&scope=x" })).toEqual({ state: "s1", code: "c1", error: "" });
    expect(readOAuthReturn({ pathname: "/oauth/callback", search: "?error=access_denied&state=s1" })).toEqual({ state: "s1", code: "", error: "access_denied" });
    expect(readOAuthReturn({ pathname: "/", search: "?state=s1&code=c1" })).toBeNull();
    expect(readOAuthReturn({ pathname: "/oauth/callback/extra", search: "?state=s1&code=c1" })).toBeNull();
  });
});
