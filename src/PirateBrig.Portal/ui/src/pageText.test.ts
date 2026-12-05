import { describe, expect, it } from "vitest";

// Everything a page tells the owner is on the page. The owner can be reading it away from the repository, so no page sends them to a
// file: a note that is too long to show inline is folded away on the page itself.
const sources = import.meta.glob(["./*.ts", "./*.tsx", "./pages/*.tsx"], { query: "?raw", import: "default", eager: true }) as Record<string, string>;

describe("the text of the pages", () => {
  it("never sends the owner to a document in the repository", () => {
    const files = Object.entries(sources).filter(([path]) => !/\.test\.tsx?$/.test(path));
    expect(files.length).toBeGreaterThan(10);
    const found = files.flatMap(([path, text]) => text.split("\n").map((line, i) => ({ path, line: i + 1, text: line })).filter(l => /\bdocs\/|[A-Za-z_]\.md\b/.test(l.text)));
    expect(found.map(f => `${f.path}:${f.line}: ${f.text.trim().slice(0, 100)}`)).toEqual([]);
  });
});
