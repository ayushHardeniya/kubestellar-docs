import { describe, expect, it } from "vitest";

import { REGISTRY_URL } from "@/app/[locale]/marketplace/lib/constants";

/**
 * Regression guard for docs#8223: the marketplace registry and its item
 * download URLs are browser-fetched from raw.githubusercontent.com, so the
 * CSP connect-src directive must permit that exact origin without widening
 * unrelated directives.
 */

type HeaderEntry = { key: string; value: string };
type HeaderRule = { source: string; headers: HeaderEntry[] };
type NextConfigWithHeaders = {
  headers: () => Promise<HeaderRule[]>;
};

async function loadConfig(): Promise<NextConfigWithHeaders> {
  const { default: nextConfigFactory } = await import("../../next.config");
  const config =
    typeof nextConfigFactory === "function"
      ? nextConfigFactory("", {})
      : nextConfigFactory;
  return config as NextConfigWithHeaders;
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...tokens] = trimmed.split(/\s+/);
    directives.set(name, tokens);
  }
  return directives;
}

async function loadGlobalCsp() {
  const config = await loadConfig();
  const rules = await config.headers();
  const globalRule = rules.find(rule => rule.source === "/(.*)");
  expect(globalRule, "expected a global header rule for /(.*)").toBeDefined();

  const cspHeader = globalRule!.headers.find(
    header => header.key === "Content-Security-Policy"
  );
  expect(cspHeader, "expected a Content-Security-Policy header").toBeDefined();

  return {
    headers: globalRule!.headers,
    csp: cspHeader!.value,
    directives: parseCspDirectives(cspHeader!.value),
  };
}

describe("Content-Security-Policy configuration (docs#8223)", () => {
  it("permits the marketplace registry and download origin in connect-src", async () => {
    const { directives } = await loadGlobalCsp();
    const connectSrc = directives.get("connect-src") ?? [];

    // REGISTRY_URL is the registry endpoint; InstallModal fetches item
    // downloadUrl values whose origin is the same raw.githubusercontent.com
    // host (the upstream registry pins every downloadUrl to that origin).
    expect(new URL(REGISTRY_URL).origin).toBe(
      "https://raw.githubusercontent.com"
    );
    expect(connectSrc).toContain(new URL(REGISTRY_URL).origin);
  });

  it("keeps connect-src as a narrow explicit allowlist", async () => {
    const { directives } = await loadGlobalCsp();
    const connectSrc = directives.get("connect-src") ?? [];

    expect([...connectSrc].sort()).toEqual(
      [
        "'self'",
        "https://api.github.com",
        "https://raw.githubusercontent.com",
        "https://www.google-analytics.com",
      ].sort()
    );
    expect(connectSrc).not.toContain("*");
    expect(connectSrc).not.toContain("https:");
  });

  it("preserves unrelated CSP directives and global security headers", async () => {
    const { headers, directives } = await loadGlobalCsp();

    expect(directives.get("default-src")).toEqual(["'self'"]);
    expect(directives.get("script-src")).toEqual([
      "'self'",
      "'unsafe-inline'",
      "'wasm-unsafe-eval'",
      "https://www.googletagmanager.com",
      "https://www.google-analytics.com",
    ]);
    expect(directives.get("style-src")).toEqual(["'self'", "'unsafe-inline'"]);
    expect(directives.get("img-src")).toEqual([
      "'self'",
      "data:",
      "blob:",
      "https:",
    ]);
    expect(directives.get("font-src")).toEqual(["'self'", "data:"]);
    expect(directives.get("worker-src")).toEqual(["blob:"]);
    expect(directives.get("frame-src")).toEqual(["'none'"]);
    expect(directives.get("frame-ancestors")).toEqual(["'none'"]);
    expect(directives.get("base-uri")).toEqual(["'self'"]);
    expect(directives.get("form-action")).toEqual(["'self'"]);
    expect([...directives.keys()].sort()).toEqual(
      [
        "base-uri",
        "connect-src",
        "default-src",
        "font-src",
        "form-action",
        "frame-ancestors",
        "frame-src",
        "img-src",
        "script-src",
        "style-src",
        "worker-src",
      ].sort()
    );

    expect(headers).toEqual(
      expect.arrayContaining([
        { key: "X-Frame-Options", value: "DENY" },
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
        {
          key: "Permissions-Policy",
          value: "camera=(), microphone=(), geolocation=()",
        },
        {
          key: "Strict-Transport-Security",
          value: "max-age=63072000; includeSubDomains; preload",
        },
      ])
    );
  });
});
