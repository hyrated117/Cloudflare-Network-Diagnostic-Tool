// Starts `main-health-audit.yml` every fifteen minutes with `workflow_dispatch`.
//
// GitHub's `schedule` trigger is best effort: it delays and drops runs under load. The
// audit's quarter-hourly cron produced fifteen runs in five days, 5.1 to 13 hours apart,
// none of them on one of its minutes. A dispatch starts in seconds, so this Worker holds
// the timer instead. The workflow keeps its own cron as the fallback, and the audit judges
// a run from either trigger the same way.
//
// One request per cron, with no retry: the next cron is fifteen minutes away, so a second
// attempt would spend the time the schedule already gives back. A failed dispatch throws,
// and the throw is the line `wrangler tail` shows.
//
// The dispatch token is either a fine-grained personal access token with `Actions: write`
// on the one repository, or an installation token minted from a GitHub App with that
// permission. A fine-grained token expires and needs renewal; GitHub App installation
// tokens expire after an hour and are minted again on every dispatch, so the App path
// needs no expiry reminder. The heartbeat secret is a random value shared with the
// workflow's `WORKER_HEARTBEAT_SECRET` Actions secret; it signs each dispatch so the
// dispatcher watch can verify that a marked run came from this Worker. `dispatch` reads
// the secrets from `env`. Nothing here writes to the repository itself.

const OWNER = "hyrated117";
const REPO = "Cloudflare-Network-Diagnostic-Tool";
const WORKFLOW = "main-health-audit.yml";
const REF = "main";
const DISPATCH_URL = `https://api.github.com/repos/${OWNER}/${REPO}/actions/workflows/${WORKFLOW}/dispatches`;
const PROOF_VERSION = "v1";
const PROOF_SCOPE = `main-health-dispatch:${OWNER}/${REPO}:${WORKFLOW}:${REF}`;

export default {
  async scheduled(controller, env) {
    await dispatch(env, new Date(controller.scheduledTime));
  },

  // The cron is the only way this Worker starts a run, so a request to its public name
  // cannot start runs nobody asked for. It answers instead of acting.
  async fetch() {
    return new Response(
      "This Worker starts the main health audit on its cron, every fifteen minutes. " +
        "A request does not start a run.\n",
      { headers: { "content-type": "text/plain; charset=utf-8" } }
    );
  },
};

async function dispatch(env, at) {
  const { token, pat } = await githubToken(env);
  const heartbeat = env.WORKER_HEARTBEAT_SECRET;
  if (!heartbeat) {
    throw new Error(
      "WORKER_HEARTBEAT_SECRET is not set: add it with `npx wrangler secret put WORKER_HEARTBEAT_SECRET`"
    );
  }
  const issued = Math.floor(Date.now() / 1000);
  const proof = await signProof(heartbeat, `${PROOF_SCOPE}:${issued}`, issued);
  const response = await fetch(DISPATCH_URL, {
    method: "POST",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      "user-agent": "main-health-dispatch",
      "x-github-api-version": "2022-11-28",
    },
    body: JSON.stringify({
      ref: REF,
      inputs: { dispatched_by: "main-health-dispatch", worker_proof: proof },
    }),
  });
  if (response.status === 204) {
    console.log(
      `dispatched ${OWNER}/${REPO} ${WORKFLOW} on ${REF} at ${at.toISOString()}`
    );
    if (pat) warnIfExpiring(response.headers);
    return;
  }
  const text = (await response.text()).slice(0, 300);
  throw new Error(
    `could not dispatch ${OWNER}/${REPO} ${WORKFLOW} on ${REF}: GitHub answered ${response.status}${text ? `: ${text}` : ""}`
  );
}

async function githubToken(env) {
  const pat = env.GITHUB_DISPATCH_TOKEN;
  if (pat) return { token: pat, pat: true };
  const appId = env.GITHUB_APP_ID;
  const key = env.GITHUB_APP_PRIVATE_KEY;
  const installation = env.GITHUB_APP_INSTALLATION_ID;
  if (appId && key && installation) {
    return {
      token: await appInstallationToken(appId, key, installation),
      pat: false,
    };
  }
  throw new Error(
    "no dispatch token is set: add the fine-grained token with `npx wrangler secret put GITHUB_DISPATCH_TOKEN`, or set GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID and GITHUB_APP_PRIVATE_KEY for a GitHub App"
  );
}

function base64url(value) {
  const bytes = value instanceof Uint8Array ? value : new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemBytes(pem) {
  const body = String(pem)
    .replace(/\\n/g, "\n")
    .replace(/-----[^-]+-----/g, "")
    .replace(/\s+/g, "");
  return Uint8Array.from(atob(body), (character) => character.charCodeAt(0));
}

async function appInstallationToken(appId, privateKey, installation) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64url(
    JSON.stringify({ iat: now - 60, exp: now + 540, iss: String(appId) })
  );
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemBytes(privateKey),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(`${header}.${payload}`)
  );
  const jwt = `${header}.${payload}.${base64url(new Uint8Array(signature))}`;
  const response = await fetch(
    `https://api.github.com/app/installations/${installation}/access_tokens`,
    {
      method: "POST",
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Bearer ${jwt}`,
        "user-agent": "main-health-dispatch",
        "x-github-api-version": "2022-11-28",
      },
    }
  );
  if (response.status !== 201) {
    const text = (await response.text()).slice(0, 300);
    throw new Error(
      `could not mint a GitHub App token for installation ${installation}: GitHub answered ${response.status}${text ? `: ${text}` : ""}`
    );
  }
  const answer = await response.json();
  if (!answer.token) throw new Error("GitHub App token response carried no token");
  return answer.token;
}

function warnIfExpiring(headers) {
  const expiry = headers && typeof headers.get === "function"
    ? headers.get("github-authentication-token-expiration")
    : null;
  if (!expiry) return;
  const when = Date.parse(expiry);
  if (Number.isNaN(when)) return;
  const days = Math.floor((when - Date.now()) / 86400000);
  if (days <= 14) {
    console.log(
      `warning: GITHUB_DISPATCH_TOKEN expires on ${expiry} (${days} day(s)); renew it or switch to GitHub App secrets`
    );
  }
}

async function signProof(secret, message, issued) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  const hex = Array.from(new Uint8Array(signature), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
  return `${PROOF_VERSION}.${issued}.${hex}`;
}
