import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { request as httpsRequest } from "node:https";
import type { IncomingHttpHeaders } from "node:http";

const MAX_RESPONSE_BYTES = 200 * 1024;
const REQUEST_TIMEOUT_MS = 6_000;

type ResolvedAddress = {
  address: string;
  family: number;
};

type DownloadResponse = {
  statusCode: number;
  headers: IncomingHttpHeaders;
  body: Buffer;
};

function ipv4Number(address: string): number {
  return address
    .split(".")
    .reduce((value, octet) => (value << 8) | Number(octet), 0) >>> 0;
}

function isPrivateIpv4(address: string): boolean {
  const value = ipv4Number(address);
  const ranges: Array<[number, number]> = [
    [0x00000000, 8],
    [0x0a000000, 8],
    [0x64400000, 10],
    [0x7f000000, 8],
    [0xa9fe0000, 16],
    [0xac100000, 12],
    [0xc0000000, 24],
    [0xc0000200, 24],
    [0xc0586300, 24],
    [0xc0a80000, 16],
    [0xc6120000, 15],
    [0xc6336400, 24],
    [0xcb007100, 24],
    [0xe0000000, 4],
    [0xf0000000, 4],
  ];

  return ranges.some(([network, prefix]) => {
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (value & mask) === (network & mask);
  });
}

function ipv6Number(address: string): bigint | undefined {
  let normalized = address.toLowerCase().split("%")[0];
  if (!normalized) return undefined;

  if (normalized.includes(".")) {
    const lastColon = normalized.lastIndexOf(":");
    const ipv4 = normalized.slice(lastColon + 1);
    if (isIP(ipv4) !== 4) return undefined;
    const value = ipv4Number(ipv4);
    normalized = `${normalized.slice(0, lastColon)}:${(value >>> 16).toString(16)}:${(value & 0xffff).toString(16)}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return undefined;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missingWords = 8 - left.length - right.length;
  if (missingWords < 0 || (halves.length === 1 && missingWords !== 0)) {
    return undefined;
  }

  const words = [
    ...left,
    ...Array.from({ length: missingWords }, () => "0"),
    ...right,
  ];
  if (words.length !== 8 || words.some((word) => !/^[0-9a-f]{1,4}$/.test(word))) {
    return undefined;
  }

  return words.reduce(
    (value, word) =>
      (value << BigInt(16)) | BigInt(`0x${word}`),
    BigInt(0),
  );
}

function isPrivateAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return isPrivateIpv4(address);
  if (family !== 6) return true;

  const value = ipv6Number(address);
  if (value === undefined) return true;

  const ipv4MappedPrefix = BigInt(0xffff);
  if (value >> BigInt(32) === ipv4MappedPrefix) {
    const mappedIpv4 = Number(value & BigInt(0xffffffff));
    const mapped = [
      (mappedIpv4 >>> 24) & 0xff,
      (mappedIpv4 >>> 16) & 0xff,
      (mappedIpv4 >>> 8) & 0xff,
      mappedIpv4 & 0xff,
    ].join(".");
    return isPrivateIpv4(mapped);
  }

  const globalUnicastPrefix = value >> BigInt(125);
  const documentationNetwork = BigInt("0x20010db8");
  const specialPurposeNetwork = BigInt("0x20010000");
  return (
    value === BigInt(0) ||
    value === BigInt(1) ||
    globalUnicastPrefix !== BigInt(1) ||
    value >> BigInt(96) === documentationNetwork ||
    value >> BigInt(105) === specialPurposeNetwork >> BigInt(9) ||
    value >> BigInt(64) === BigInt(0x100)
  );
}

function normalizeGithubBlobUrl(url: URL): URL {
  const match = url.pathname.match(
    /^\/([^/]+)\/([^/]+)\/blob\/([^/]+)(\/.*)?$/,
  );
  if (url.hostname !== "github.com" || !match) return url;

  const [, owner, repository, branch, filePath = ""] = match;
  return new URL(
    `https://raw.githubusercontent.com/${owner}/${repository}/${branch}${filePath}${url.search}`,
  );
}

async function resolvePublicAddresses(
  hostname: string,
  deadline: number,
): Promise<ResolvedAddress[]> {
  const cleanHostname = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    cleanHostname === "localhost" ||
    cleanHostname.endsWith(".localhost") ||
    cleanHostname.endsWith(".local") ||
    cleanHostname.endsWith(".internal")
  ) {
    throw new Error("Local and private network destinations are not allowed.");
  }

  const family = isIP(cleanHostname);
  let addresses: ResolvedAddress[];
  if (family) {
    addresses = [{ address: cleanHostname, family }];
  } else {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error("Remote DNS resolution exceeded the 6 second timeout.");
    }

    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      addresses = await Promise.race([
        lookup(cleanHostname, { all: true, verbatim: true }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () =>
              reject(
                new Error("Remote DNS resolution exceeded the 6 second timeout."),
              ),
            remainingMs,
          );
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  if (
    addresses.length === 0 ||
    addresses.some(({ address }) => isPrivateAddress(address))
  ) {
    throw new Error("Local and private network destinations are not allowed.");
  }

  return addresses;
}

function downloadPinnedHttps(
  url: URL,
  addresses: ResolvedAddress[],
  timeoutMs: number,
): Promise<DownloadResponse> {
  const address = addresses[0];
  const cleanHostname = url.hostname.replace(/^\[|\]$/g, "");
  const requestPath = `${url.pathname}${url.search}`;

  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      {
        protocol: "https:",
        hostname: address.address,
        family: address.family,
        port: 443,
        path: requestPath,
        method: "GET",
        servername: isIP(cleanHostname) ? undefined : cleanHostname,
        headers: {
          Host: url.host,
          Accept: "text/plain, application/json, */*",
          "User-Agent": "AgentGuardAI/1.0",
        },
      },
      (response) => {
        const declaredLength = Number(response.headers["content-length"]);
        if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
          req.destroy(new Error("Remote file exceeds the 200 KB limit."));
          return;
        }

        const chunks: Buffer[] = [];
        let bytesRead = 0;
        response.on("data", (chunk: Buffer | string) => {
          const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          bytesRead += data.byteLength;
          if (bytesRead > MAX_RESPONSE_BYTES) {
            req.destroy(new Error("Remote file exceeds the 200 KB limit."));
            return;
          }
          chunks.push(data);
        });
        response.on("end", () => {
          resolve({
            statusCode: response.statusCode ?? 502,
            headers: response.headers,
            body: Buffer.concat(chunks),
          });
        });
        response.on("error", reject);
      },
    );

    const timeout = setTimeout(() => {
      req.destroy(new Error("Remote download exceeded the 6 second timeout."));
    }, timeoutMs);
    req.on("close", () => clearTimeout(timeout));
    req.on("error", reject);
    req.end();
  });
}

export async function POST(request: Request): Promise<Response> {
  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    return Response.json(
      { error: "Request body must be valid JSON." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  if (
    !payload ||
    typeof payload !== "object" ||
    typeof (payload as Record<string, unknown>).url !== "string"
  ) {
    return Response.json(
      { error: "A URL is required." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  const input = (payload as { url: string }).url.trim();
  if (input.length === 0 || input.length > 2_048) {
    return Response.json(
      { error: "URL must be between 1 and 2,048 characters." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return Response.json(
      { error: "Enter a valid HTTPS URL." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    (url.port !== "" && url.port !== "443")
  ) {
    return Response.json(
      { error: "Only public HTTPS URLs on port 443 are supported." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  url = normalizeGithubBlobUrl(url);
  try {
    const deadline = Date.now() + REQUEST_TIMEOUT_MS;
    const addresses = await resolvePublicAddresses(url.hostname, deadline);
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error("Remote download exceeded the 6 second timeout.");
    }
    const result = await downloadPinnedHttps(url, addresses, remainingMs);

    if (result.statusCode >= 300 && result.statusCode < 400) {
      return Response.json(
        { error: "Redirects are not followed; use the final HTTPS URL." },
        { status: 502, headers: { "Cache-Control": "no-store" } },
      );
    }
    if (result.statusCode < 200 || result.statusCode >= 300) {
      return Response.json(
        { error: `Remote server returned HTTP ${result.statusCode}.` },
        { status: 502, headers: { "Cache-Control": "no-store" } },
      );
    }

    let content: string;
    try {
      content = new TextDecoder("utf-8", { fatal: true }).decode(result.body);
    } catch {
      return Response.json(
        { error: "Remote file is not valid UTF-8 text." },
        { status: 502, headers: { "Cache-Control": "no-store" } },
      );
    }

    const finalSegment = url.pathname.split("/").filter(Boolean).at(-1);
    const fileName = finalSegment ? decodeURIComponent(finalSegment) : "skill.md";

    return Response.json(
      { content, fileName: fileName.slice(0, 255) },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Remote file could not be fetched.";
    return Response.json(
      { error: message },
      { status: 502, headers: { "Cache-Control": "no-store" } },
    );
  }
}
