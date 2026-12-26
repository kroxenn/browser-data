const allowedHosts = new Set([
  "example.com",
  "www.example.org",
]);

const allowedOrigin = "https://kroxenn.github.io";

export default {
  async fetch(request) {
    const origin = request.headers.get("Origin");
    const corsHeaders = {
      "Access-Control-Allow-Origin": allowedOrigin,
      "Access-Control-Allow-Methods": "GET, OPTIONS",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    if (request.method !== "GET") {
      return new Response("Nur GET erlaubt", { status: 405 });
    }

    if (origin && origin !== allowedOrigin) {
      return new Response("Origin nicht erlaubt", { status: 403 });
    }

    const requestUrl = new URL(request.url);
    const rawUrl = requestUrl.searchParams.get("url");

    if (!rawUrl) {
      return new Response("Parameter url fehlt", { status: 400 });
    }

    let target;
    try {
      target = new URL(rawUrl);
    } catch {
      return new Response("Ungültige URL", { status: 400 });
    }

    if (target.protocol !== "https:" || !allowedHosts.has(target.hostname)) {
      return new Response("Ziel nicht freigegeben", { status: 403 });
    }

    try {
      const upstream = await fetch(target.toString(), { redirect: "manual" });

      // Keine Weiterleitungen an möglicherweise nicht freigegebene Ziele folgen.
      if (upstream.status >= 300 && upstream.status < 400) {
        return new Response("Weiterleitungen werden nicht unterstützt", {
          status: 502,
          headers: corsHeaders,
        });
      }

      const headers = new Headers(corsHeaders);
      headers.set(
        "Content-Type",
        upstream.headers.get("Content-Type") ?? "application/octet-stream"
      );

      return new Response(upstream.body, {
        status: upstream.status,
        headers,
      });
    } catch {
      return new Response("Zielseite nicht erreichbar", {
        status: 502,
        headers: corsHeaders,
      });
    }
  },
};
