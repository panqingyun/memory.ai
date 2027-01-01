/**
 * Main Cloudflare Worker entrypoint for https://memory.net.ai
 * - / and /guide/           -> Trilingual AI Memory landing & architecture guide
 * - /memory/                -> Zero-knowledge E2EE Memory Hub Web App (v2.7.0)
 * - /memory/api/*           -> Full Cloudflare D1 backend API
 * - /memory/guide, /downloads/* -> Markdown guide & AI skill zip
 */

import { handleApi } from "./api.js";
import { GUIDE, HOME, SITE_HEADERS } from "./site.js";

const APP_CSP =
  "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; " +
  "script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; " +
  "form-action 'none'; frame-ancestors 'none'";

async function serveAsset(env, request, assetPath, extraHeaders = {}) {
  if (!env.ASSETS) {
    return new Response("Static assets binding missing", { status: 500 });
  }
  const url = new URL(request.url);
  url.pathname = assetPath;
  const assetReq = new Request(url.toString(), { method: request.method === "HEAD" ? "HEAD" : "GET" });
  const res = await env.ASSETS.fetch(assetReq);
  if (!res.ok) return new Response("Not Found", { status: 404 });

  const headers = new Headers(res.headers);
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  return new Response(request.method === "HEAD" ? null : res.body, { status: 200, headers });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.hostname === "www.memory.net.ai") {
      url.hostname = "memory.net.ai";
      return Response.redirect(url.toString(), 301);
    }

    const p = url.pathname;
    const method = request.method.toUpperCase();

    // Public trilingual landing & guide
    if (p === "/" || p === "/index.html") {
      if (method !== "GET" && method !== "HEAD") return new Response("Method Not Allowed", { status: 405 });
      return new Response(method === "HEAD" ? null : HOME, { status: 200, headers: SITE_HEADERS });
    }
    if (p === "/guide" || p === "/guide/" || p === "/guide/index.html") {
      if (method !== "GET" && method !== "HEAD") return new Response("Method Not Allowed", { status: 405 });
      return new Response(method === "HEAD" ? null : GUIDE, { status: 200, headers: SITE_HEADERS });
    }
    if (p === "/robots.txt") {
      return new Response("User-agent: *\nAllow: /\nDisallow: /memory/api/\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=3600" },
      });
    }
    if (p === "/favicon.ico" || p === "/memory/favicon.ico") {
      return new Response(null, { status: 204 });
    }

    // Redirect /memory -> /memory/
    if (p === "/memory") {
      url.pathname = "/memory/";
      return Response.redirect(url.toString(), 301);
    }

    // Memory Hub routes under /memory/*
    if (p.startsWith("/memory/")) {
      const sub = p.slice("/memory/".length);

      if (sub.startsWith("api/")) {
        return handleApi(request, env, sub.slice("api/".length));
      }
      if (method !== "GET" && method !== "HEAD") {
        return new Response(JSON.stringify({ error: "method not allowed" }), {
          status: 405,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }
      if (sub === "" || sub === "index.html") {
        return serveAsset(env, request, "/memory/index.html", {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": APP_CSP,
          "X-Frame-Options": "DENY",
        });
      }
      if (sub === "guide" || sub === "guide.html" || sub === "guide.md" || sub === "llms.txt") {
        return serveAsset(env, request, "/memory/guide.md", {
          "Content-Type": "text/markdown; charset=utf-8",
        });
      }
      if (sub === "downloads/guide.md") {
        return serveAsset(env, request, "/memory/guide.md", {
          "Content-Type": "text/markdown; charset=utf-8",
          "Content-Disposition": 'attachment; filename="memory-hub-guide.md"; filename*=UTF-8\'\'%E6%8E%A5%E5%85%A5%E6%8C%87%E5%8D%97.md',
        });
      }
      if (sub === "downloads/ai-memory-skill.zip") {
        return serveAsset(env, request, "/memory/downloads/ai-memory-skill.zip", {
          "Content-Type": "application/zip",
          "Content-Disposition": 'attachment; filename="ai-memory-skill.zip"',
        });
      }
    }

    return new Response("Not Found", {
      status: 404,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  },
};
