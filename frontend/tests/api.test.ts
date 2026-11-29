import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../lib/api";

const fetchMock = vi.fn();

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("api request", () => {
  it("posts JSON with credentials and parses the response", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse({ investigation: { id: "inv-1" }, queued: false, paused: false, message: "saved" }, 202),
    );

    const result = await api.submit({ input: "https://example.com", input_type: "url" });

    expect(result).toEqual({
      investigation: { id: "inv-1" },
      queued: false,
      paused: false,
      message: "saved",
    });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/v1/investigations");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    expect(init.cache).toBe("no-store");
    expect(init.headers).toMatchObject({ "Content-Type": "application/json" });
    expect(JSON.parse(String(init.body))).toEqual({
      input: "https://example.com",
      input_type: "url",
    });
  });

  it("surfaces the structured API error message and status", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse({ error: { message: "Too many requests.", status: 429 } }, 429),
    );

    await expect(api.status()).rejects.toMatchObject({
      name: "ApiError",
      message: "Too many requests.",
      status: 429,
    });
  });

  it("falls back to the HTTP status when the error body is not JSON", async () => {
    fetchMock.mockResolvedValue(new Response("upstream failure", { status: 502 }));

    await expect(api.meta()).rejects.toMatchObject({
      message: "Request failed with HTTP 502.",
      status: 502,
    });
  });

  it("reports an unreachable backend as status zero", async () => {
    fetchMock.mockRejectedValue(new TypeError("network down"));

    await expect(api.me()).rejects.toMatchObject({
      name: "ApiError",
      status: 0,
    });
  });

  it("returns undefined for 204 responses", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));

    await expect(api.remove("inv-1")).resolves.toBeUndefined();
  });

  it("builds export and sign-in URLs under the API prefix", () => {
    expect(api.exportUrl("inv-1")).toBe("/api/v1/investigations/inv-1/export");
    expect(api.signInUrl).toBe("/api/v1/auth/google/start");
  });
});
