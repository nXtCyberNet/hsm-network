const blocksBody = document.getElementById("blocksBody");
// --- Encryption Timeline Mermaid Render ---
window.addEventListener("DOMContentLoaded", () => {
  if (window.mermaid) {
    window.mermaid.initialize({ startOnLoad: false });
    const el = document.getElementById("mermaidTimeline");
    if (el) {
      window.mermaid.render("encryptionTimelineSvg", el.textContent, (svgCode) => {
        el.outerHTML = svgCode;
      });
    }
  } else {
    const fallback = document.getElementById("mermaidFallback");
    if (fallback) fallback.style.display = "block";
  }
});
const chainStatus = document.getElementById("chainStatus");
const signerStatus = document.getElementById("signerStatus");
const verifyBtn = document.getElementById("verifyBtn");
const verifyOutput = document.getElementById("verifyOutput");

const backendUrlInput = document.getElementById("backendUrlInput");
const saveBackendBtn = document.getElementById("saveBackendBtn");
const backendOutput = document.getElementById("backendOutput");

const nodeIdInput = document.getElementById("nodeIdInput");
const saveIdentityBtn = document.getElementById("saveIdentityBtn");
const identityOutput = document.getElementById("identityOutput");

const generateKeysBtn = document.getElementById("generateKeysBtn");
const registerKeyBtn = document.getElementById("registerKeyBtn");
const keyOutput = document.getElementById("keyOutput");
const publicKeyOutput = document.getElementById("publicKeyOutput");

const messageModeSelect = document.getElementById("messageModeSelect");
const recipientField = document.getElementById("recipientField");
const recipientIdInput = document.getElementById("recipientIdInput");
const messageInput = document.getElementById("messageInput");
const sendMessageBtn = document.getElementById("sendMessageBtn");
const sendOutput = document.getElementById("sendOutput");

const vizRangeSelect = document.getElementById("vizRangeSelect");
const chainSummary = document.getElementById("chainSummary");
const chainSvg = document.getElementById("chainSvg");
const chainEmpty = document.getElementById("chainEmpty");
const chainDetails = document.getElementById("chainDetails");

const LS_BACKEND_URL = "forgesentinel.backend_url";
const LS_NODE_ID = "forgesentinel.node_id";
const LS_E2E_PRIVATE_JWK = "forgesentinel.e2e.private_jwk";
const LS_E2E_PUBLIC_JWK = "forgesentinel.e2e.public_jwk";
const LS_E2E_PUBLIC_HEX = "forgesentinel.e2e.public_hex";

const state = {
  backendUrl: "",
  blocks: [],
  decrypted: {},
  identity: {
    nodeId: "web-user-01",
  },
  e2e: {
    privateJwk: null,
    publicJwk: null,
    publicHex: "",
  },
  recipientKeyCache: {},
  viz: {
    selectedBlockIndex: null,
  },
};

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getApiBase() {
  if (state.backendUrl) {
    return state.backendUrl.replace(/\/+$/, "");
  }
  const defaultPort = location.port === "3000" || location.port === "" ? ":18290" : `:${location.port}`;
  return `${location.protocol}//${location.hostname}${defaultPort}`;
}

function getWsBase() {
  if (state.backendUrl) {
    const url = state.backendUrl.replace(/\/+$/, "");
    return url.replace(/^http/, "ws");
  }
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  const defaultPort = location.port === "3000" || location.port === "" ? ":18290" : `:${location.port}`;
  return `${protocol}//${location.hostname}${defaultPort}`;
}

function setChainStatus(status) {
  chainStatus.className = "badge";
  chainStatus.textContent = `Chain: ${status}`;
  if (status === "NORMAL") {
    chainStatus.classList.add("badge-ok");
  } else if (status === "FROZEN") {
    chainStatus.classList.add("badge-bad");
  } else {
    chainStatus.classList.add("badge-neutral");
  }
}

function setSignerConnected(connected) {
  signerStatus.className = "badge";
  signerStatus.textContent = connected ? "Signer: connected" : "Signer: disconnected";
  signerStatus.classList.add(connected ? "badge-ok" : "badge-bad");
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sortedBlocks() {
  return state.blocks
    .slice()
    .sort((a, b) => Number(a.index || 0) - Number(b.index || 0));
}

function shortHash(value, size = 12) {
  const text = String(value || "");
  return text ? text.slice(0, size) : "-";
}

function trimLabel(value, max = 12) {
  const text = String(value || "");
  if (text.length <= max) {
    return text;
  }
  return `${text.slice(0, max - 1)}...`;
}

function visibleBlocksForViz(blocks) {
  const raw = vizRangeSelect ? vizRangeSelect.value : "50";
  if (raw === "all") {
    return blocks;
  }

  const limit = Number.parseInt(raw, 10);
  if (Number.isNaN(limit) || limit <= 0) {
    return blocks;
  }
  return blocks.slice(-limit);
}

function updateChainDetails(block, ordered = sortedBlocks()) {
  if (!block) {
    chainDetails.textContent = "Select a node to inspect block and hash-link details.";
    return;
  }

  const index = ordered.findIndex((entry) => entry.index === block.index);
  let expectedPrevHash = null;
  let linkStatus = "genesis";

  if (index > 0) {
    expectedPrevHash = ordered[index - 1].block_hash || "";
    linkStatus = block.prev_hash === expectedPrevHash ? "ok" : "mismatch";
  } else if (block.index > 1) {
    linkStatus = "window-start";
  }

  const detail = {
    index: block.index,
    timestamp: new Date((block.ts || 0) * 1000).toISOString(),
    signer: block.signer || "",
    verified: Boolean(block.verified),
    event_type: block.event?.type || "",
    from: block.event?.from || "",
    recipient: block.event?.recipient_id || null,
    encrypted: Boolean(block.event?.encrypted),
    link_status: linkStatus,
    prev_hash: block.prev_hash || "",
    expected_prev_hash: expectedPrevHash,
    event_hash: block.event_hash || "",
    block_hash: block.block_hash || "",
  };

  chainDetails.textContent = JSON.stringify(detail, null, 2);
}

function renderChainVisualizer() {
  const ordered = sortedBlocks();
  const blocks = visibleBlocksForViz(ordered);

  if (!blocks.length) {
    chainSummary.textContent = "No blocks in the chain yet.";
    chainSvg.innerHTML = "";
    chainEmpty.classList.remove("hidden");
    updateChainDetails(null, ordered);
    return;
  }

  chainEmpty.classList.add("hidden");

  if (!blocks.some((block) => block.index === state.viz.selectedBlockIndex)) {
    state.viz.selectedBlockIndex = blocks[blocks.length - 1].index;
  }

  const width = Math.max(1000, blocks.length * 135);
  const height = 250;
  const padX = 72;
  const baseY = Math.round(height / 2);
  const step = blocks.length > 1 ? (width - padX * 2) / (blocks.length - 1) : 0;

  const points = blocks.map((block, idx) => {
    const x = Math.round(padX + idx * step);
    const y = baseY + (idx % 2 === 0 ? -30 : 30);
    return { block, x, y };
  });

  let linksSvg = "";
  if (points.length && points[0].block.index > 1) {
    const first = points[0];
    linksSvg += `<path class="chain-link unknown" d="M ${Math.max(12, first.x - 56)} ${first.y} L ${first.x - 14} ${first.y}" />`;
  }

  let linkIssues = 0;
  for (let i = 1; i < points.length; i++) {
    const prev = points[i - 1];
    const curr = points[i];
    const linked = curr.block.prev_hash === (prev.block.block_hash || "");
    const linkClass = linked ? "ok" : "bad";
    if (!linked) {
      linkIssues++;
    }

    const controlX = Math.round((prev.x + curr.x) / 2);
    const controlY = baseY + (i % 2 === 0 ? -46 : 46);
    linksSvg += `<path class="chain-link ${linkClass}" d="M ${prev.x} ${prev.y} Q ${controlX} ${controlY} ${curr.x} ${curr.y}" />`;
  }

  const nodesSvg = points
    .map(({ block, x, y }) => {
      const type = escapeHtml(trimLabel(block.event?.type || "event", 11));
      const hash = escapeHtml(shortHash(block.block_hash, 10));
      const nodeClass = block.verified ? "ok" : "bad";
      const selectedClass = block.index === state.viz.selectedBlockIndex ? "selected" : "";

      return `<g class="chain-node ${nodeClass} ${selectedClass}" data-index="${block.index}" transform="translate(${x} ${y})">
        <circle r="18"></circle>
        <text class="chain-index" text-anchor="middle" y="4">#${block.index}</text>
        <text class="subhash" text-anchor="middle" y="34">${hash}</text>
        <text class="subhash" text-anchor="middle" y="50">${type}</text>
      </g>`;
    })
    .join("");

  chainSvg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  chainSvg.innerHTML = `<g class="chain-links">${linksSvg}</g><g class="chain-nodes">${nodesSvg}</g>`;

  for (const node of chainSvg.querySelectorAll(".chain-node")) {
    node.addEventListener("click", () => {
      const index = Number.parseInt(node.getAttribute("data-index") || "", 10);
      if (!Number.isNaN(index)) {
        state.viz.selectedBlockIndex = index;
        renderChainVisualizer();
      }
    });
  }

  chainSummary.textContent = `Showing ${blocks.length} block(s) #${blocks[0].index} -> #${blocks[blocks.length - 1].index} | Link issues: ${linkIssues}`;
  const selected = ordered.find((block) => block.index === state.viz.selectedBlockIndex) || blocks[blocks.length - 1];
  updateChainDetails(selected, ordered);
}

function readStoredState() {
  const backendUrl = localStorage.getItem(LS_BACKEND_URL);
  if (backendUrl && backendUrl.trim()) {
    state.backendUrl = backendUrl.trim();
  }

  const nodeId = localStorage.getItem(LS_NODE_ID);
  if (nodeId && nodeId.trim()) {
    state.identity.nodeId = nodeId.trim();
  }

  const privateJwk = localStorage.getItem(LS_E2E_PRIVATE_JWK);
  const publicJwk = localStorage.getItem(LS_E2E_PUBLIC_JWK);
  const publicHex = localStorage.getItem(LS_E2E_PUBLIC_HEX);

  if (privateJwk && publicJwk && publicHex) {
    try {
      state.e2e.privateJwk = JSON.parse(privateJwk);
      state.e2e.publicJwk = JSON.parse(publicJwk);
      state.e2e.publicHex = publicHex;
    } catch (err) {
      console.error("Failed to parse stored keys", err);
      clearStoredKeys();
    }
  }
}

function clearStoredKeys() {
  localStorage.removeItem(LS_E2E_PRIVATE_JWK);
  localStorage.removeItem(LS_E2E_PUBLIC_JWK);
  localStorage.removeItem(LS_E2E_PUBLIC_HEX);
  state.e2e.privateJwk = null;
  state.e2e.publicJwk = null;
  state.e2e.publicHex = "";
}

function updateBackendUI(message) {
  backendUrlInput.value = state.backendUrl;
  backendOutput.textContent = message || `Connected backend: ${state.backendUrl || "local origin"}`;
}

function updateIdentityUI(message) {
  nodeIdInput.value = state.identity.nodeId;
  identityOutput.textContent = message || `Identity: ${state.identity.nodeId}`;
}

function updateKeyUI(message) {
  const hasKeys = Boolean(state.e2e.publicHex && state.e2e.privateJwk);
  if (hasKeys) {
    publicKeyOutput.textContent = state.e2e.publicHex;
    keyOutput.textContent = message || "E2E key pair loaded locally.";
  } else {
    publicKeyOutput.textContent = "";
    keyOutput.textContent = message || "No local E2E key pair loaded.";
  }
}

function renderBlocks() {
  const rows = sortedBlocks()
    .reverse()
    .map((block) => {
      const verified = block.verified ? "VERIFIED" : "INVALID";
      const ts = new Date(block.ts * 1000).toLocaleString();

      const event = block.event || {};
      const recipient = event.recipient_id || "-";

      let content = event.desc || "";
      if (event.encrypted) {
        if (state.decrypted[block.index]) {
          content = state.decrypted[block.index];
        } else if (event.recipient_id && event.recipient_id !== state.identity.nodeId) {
          content = `[ENCRYPTED for ${event.recipient_id}]`;
        } else {
          content = "[ENCRYPTED_PAYLOAD]";
        }
      }

      return `<tr>
        <td>${block.index}</td>
        <td>${ts}</td>
        <td>${escapeHtml(event.type || "")}</td>
        <td>${escapeHtml(event.from || "")}</td>
        <td>${escapeHtml(recipient)}</td>
        <td>${escapeHtml(content)}</td>
        <td><code>${verified}</code></td>
      </tr>`;
    })
    .join("");

  blocksBody.innerHTML = rows || `<tr><td colspan="7">No blocks yet.</td></tr>`;
  renderChainVisualizer();
}

async function verifyChain() {
  verifyOutput.textContent = "Running chain verification...";
  const response = await fetch(`${getApiBase()}/api/verify`);
  if (!response.ok) {
    verifyOutput.textContent = `Verification failed: ${response.statusText}`;
    return;
  }
  const report = await response.json();
  verifyOutput.textContent = JSON.stringify(report, null, 2);
}

let activeSocket = null;

async function loadInitialState() {
  const [statusRes, blocksRes] = await Promise.all([
    fetch(`${getApiBase()}/api/status`),
    fetch(`${getApiBase()}/api/blocks?limit=200`),
  ]);

  if (statusRes.ok) {
    const statusPayload = await statusRes.json();
    setChainStatus(statusPayload.status || "UNKNOWN");
    setSignerConnected(Boolean(statusPayload.signer_connected));
  }

  if (blocksRes.ok) {
    state.blocks = await blocksRes.json();
    renderBlocks();
    decryptAllVisibleBlocks().catch((err) => {
      console.error("decryption pass failed", err);
    });
  }
}

function connectSocket() {
  if (activeSocket) {
    activeSocket.onclose = null;
    activeSocket.close();
  }
  const socket = new WebSocket(`${getWsBase()}/ws/chain`);
  activeSocket = socket;

  socket.onmessage = (event) => {
    try {
      const envelope = JSON.parse(event.data);
      handleSocketMessage(envelope);
    } catch (err) {
      console.error("Bad WS payload", err);
    }
  };

  socket.onclose = () => {
    setTimeout(connectSocket, 1500);
  };
}

function handleSocketMessage(envelope) {
  const payload = envelope.data || {};

  if (envelope.type === "block") {
    if (!state.blocks.find((block) => block.index === payload.index)) {
      state.blocks.push(payload);
      renderBlocks();
      maybeDecryptBlock(payload).catch((err) => {
        console.error("decrypt block error", err);
      });
    }
    return;
  }

  if (envelope.type === "compromised") {
    setChainStatus("FROZEN");
    verifyOutput.textContent = `HARDWARE ROOT COMPROMISED\nReason: ${payload.reason || "unknown"}`;
    return;
  }

  if (envelope.type === "status") {
    setChainStatus(payload.status || "UNKNOWN");
    return;
  }

  if (envelope.type === "signer_status") {
    setSignerConnected(Boolean(payload.connected));
  }
}

function isX25519Supported() {
  return typeof crypto !== "undefined" &&
    crypto.subtle &&
    typeof crypto.subtle.generateKey === "function";
}

async function generateAndStoreE2EKeys() {
  if (!isX25519Supported()) {
    throw new Error("WebCrypto API not available in this browser.");
  }

  let keyPair;
  try {
    keyPair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  } catch (err) {
    throw new Error("This browser does not support X25519 WebCrypto yet.");
  }

  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const publicHex = bytesToHex(publicRaw);
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);

  state.e2e.publicHex = publicHex;
  state.e2e.publicJwk = publicJwk;
  state.e2e.privateJwk = privateJwk;

  localStorage.setItem(LS_E2E_PUBLIC_HEX, publicHex);
  localStorage.setItem(LS_E2E_PUBLIC_JWK, JSON.stringify(publicJwk));
  localStorage.setItem(LS_E2E_PRIVATE_JWK, JSON.stringify(privateJwk));

  updateKeyUI("Generated local X25519 key pair.");
}

async function registerPublicKey() {
  const nodeId = state.identity.nodeId.trim();
  if (!nodeId) {
    throw new Error("Set node ID first.");
  }
  if (!state.e2e.publicHex) {
    throw new Error("Generate E2E keys first.");
  }

  const response = await fetch(`${getApiBase()}/api/e2e/keys/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ node_id: nodeId, public_key: state.e2e.publicHex }),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || "Failed to register public key");
  }

  keyOutput.textContent = `Registered public key for ${nodeId}.`;
}

async function fetchRecipientPublicKey(recipientId) {
  const id = recipientId.trim();
  if (!id) {
    throw new Error("recipient_id is required");
  }
  if (state.recipientKeyCache[id]) {
    return state.recipientKeyCache[id];
  }

  const response = await fetch(`${getApiBase()}/api/e2e/keys/${encodeURIComponent(id)}`);
  if (!response.ok) {
    throw new Error(`Recipient key not found for ${id}`);
  }
  const payload = await response.json();
  const key = String(payload.public_key || "").trim().toLowerCase();
  if (!key) {
    throw new Error("Recipient key response is empty");
  }

  state.recipientKeyCache[id] = key;
  return key;
}

async function sendEvent(event) {
  const response = await fetch(`${getApiBase()}/api/event`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Node-ID": state.identity.nodeId,
    },
    body: JSON.stringify(event),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || "Server rejected event");
  }

  const ack = await response.json();
  if (!ack.ok) {
    throw new Error(ack.error || "Event rejected");
  }
  return ack;
}

async function sendPublicMessage(messageText) {
  const event = {
    type: "web_message",
    from: state.identity.nodeId,
    desc: messageText,
    sensor_id: `web-${state.identity.nodeId}`,
  };
  return sendEvent(event);
}

async function sendPrivateMessage(messageText, recipientId) {
  const recipientPubHex = await fetchRecipientPublicKey(recipientId);

  const envelope = await encryptForRecipient({
    plaintext: messageText,
    senderId: state.identity.nodeId,
    recipientId,
    eventType: "private_message",
    recipientPubHex,
  });

  const event = {
    type: "private_message",
    from: state.identity.nodeId,
    desc: "[ENCRYPTED_PAYLOAD]",
    sensor_id: `web-${state.identity.nodeId}`,
    encrypted: true,
    recipient_id: recipientId,
    e2e_alg: envelope.alg,
    e2e_ephemeral_pub: envelope.ephemeralPub,
    e2e_nonce: envelope.nonce,
    ciphertext: envelope.ciphertext,
  };

  return sendEvent(event);
}

async function maybeDecryptBlock(block) {
  if (!block || !block.event || !block.event.encrypted) {
    return;
  }

  if (block.event.recipient_id !== state.identity.nodeId) {
    return;
  }

  if (!state.e2e.privateJwk || !state.e2e.publicHex) {
    return;
  }

  try {
    const plaintext = await decryptWithLocalKey(block.event);
    state.decrypted[block.index] = plaintext;
    renderBlocks();
  } catch (err) {
    console.warn("unable to decrypt block", block.index, err);
  }
}

async function decryptAllVisibleBlocks() {
  for (const block of state.blocks) {
    await maybeDecryptBlock(block);
  }
}

async function encryptForRecipient({ plaintext, senderId, recipientId, eventType, recipientPubHex }) {
  let ephKeyPair;
  try {
    ephKeyPair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  } catch (_err) {
    throw new Error("X25519 not supported in this browser.");
  }

  const recipientPubRaw = hexToBytes(recipientPubHex);
  const recipientPublicKey = await crypto.subtle.importKey("raw", recipientPubRaw, { name: "X25519" }, false, []);

  const sharedBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: recipientPublicKey },
    ephKeyPair.privateKey,
    256,
  );

  const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephKeyPair.publicKey));
  const salt = await sha256Bytes(concatBytes(ephPubRaw, recipientPubRaw));
  const aesKey = await deriveAesKey(sharedBits, salt, "ForgeSentinel-E2E-v1");

  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = textEncoder.encode(`${senderId}|${recipientId}|${eventType}`);
  const plaintextBytes = textEncoder.encode(plaintext);

  const ciphertextBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad },
    aesKey,
    plaintextBytes,
  );

  return {
    alg: "X25519-AES256-GCM",
    ephemeralPub: bytesToHex(ephPubRaw),
    nonce: bytesToHex(nonce),
    ciphertext: bytesToHex(new Uint8Array(ciphertextBuffer)),
  };
}

async function decryptWithLocalKey(event) {
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    state.e2e.privateJwk,
    { name: "X25519" },
    false,
    ["deriveBits"],
  );

  const recipientPubRaw = hexToBytes(state.e2e.publicHex);
  const ephemeralPubRaw = hexToBytes(event.e2e_ephemeral_pub || "");
  const ephemeralPublicKey = await crypto.subtle.importKey("raw", ephemeralPubRaw, { name: "X25519" }, false, []);

  const sharedBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: ephemeralPublicKey },
    privateKey,
    256,
  );

  const salt = await sha256Bytes(concatBytes(ephemeralPubRaw, recipientPubRaw));
  const aesKey = await deriveAesKey(sharedBits, salt, "ForgeSentinel-E2E-v1");

  const aad = textEncoder.encode(`${event.from}|${event.recipient_id}|${event.type}`);
  const nonce = hexToBytes(event.e2e_nonce || "");
  const ciphertext = hexToBytes(event.ciphertext || "");

  const plaintextBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad },
    aesKey,
    ciphertext,
  );

  return textDecoder.decode(plaintextBuffer);
}

async function deriveAesKey(sharedBits, salt, infoText) {
  const ikm = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveBits"]);
  const keyBits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: textEncoder.encode(infoText),
    },
    ikm,
    256,
  );

  return crypto.subtle.importKey("raw", keyBits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function sha256Bytes(input) {
  const digest = await crypto.subtle.digest("SHA-256", input);
  return new Uint8Array(digest);
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  const normalized = String(hex || "").trim().toLowerCase();
  if (normalized.length % 2 !== 0) {
    throw new Error("Invalid hex length");
  }
  const out = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(out[i])) {
      throw new Error("Invalid hex value");
    }
  }
  return out;
}

function syncRecipientField() {
  if (messageModeSelect.value === "private") {
    recipientField.classList.remove("hidden");
  } else {
    recipientField.classList.add("hidden");
  }
}

saveIdentityBtn.addEventListener("click", () => {
  const nodeId = nodeIdInput.value.trim();
  if (!nodeId) {
    updateIdentityUI("Node ID cannot be empty.");
    return;
  }
  state.identity.nodeId = nodeId;
  localStorage.setItem(LS_NODE_ID, nodeId);
  updateIdentityUI(`Saved identity: ${nodeId}`);
saveBackendBtn.addEventListener("click", () => {
  const url = backendUrlInput.value.trim();
  state.backendUrl = url;
  localStorage.setItem(LS_BACKEND_URL, url);
  updateBackendUI(`Saved backend: ${url || "local origin"}`);
  
  // Reload state
  state.blocks = [];
  state.decrypted = {};
  loadInitialState()
    .then(connectSocket)
    .catch((err) => {
      verifyOutput.textContent = `Backend error: ${err.message}`;
    });
});

  decryptAllVisibleBlocks().catch((err) => {
    console.error(err);
  });
});

generateKeysBtn.addEventListener("click", () => {
  generateAndStoreE2EKeys().catch((err) => {
    keyOutput.textContent = `Key generation failed: ${err.message}`;
  });
});

registerKeyBtn.addEventListener("click", () => {
  registerPublicKey().catch((err) => {
    keyOutput.textContent = `Register failed: ${err.message}`;
  });
});

messageModeSelect.addEventListener("change", syncRecipientField);

vizRangeSelect.addEventListener("change", () => {
  state.viz.selectedBlockIndex = null;
  renderChainVisualizer();
});

sendMessageBtn.addEventListener("click", () => {
  const mode = messageModeSelect.value;
  const messageText = messageInput.value.trim();

  if (!state.identity.nodeId.trim()) {
    sendOutput.textContent = "Set node ID before sending.";
    return;
  }
  if (!messageText) {
    sendOutput.textContent = "Message cannot be empty.";
    return;
  }

  sendOutput.textContent = "Sending...";

  const action = mode === "private"
    ? sendPrivateMessage(messageText, recipientIdInput.value.trim())
    : sendPublicMessage(messageText);

  action
    .then((ack) => {
      sendOutput.textContent = `Accepted in block #${ack.block}`;
      messageInput.value = "";
    })
    .catch((err) => {
      sendOutput.textContent = `Send failed: ${err.message}`;
    });
});

verifyBtn.addEventListener("click", () => {
  verifyChain().catch((err) => {
    verifyOutput.textContent = `Verification error: ${err.message}`;
  });
});

readStoredState();
updateBackendUI();
updateIdentityUI();
updateKeyUI();
syncRecipientField();

loadInitialState()
  .then(connectSocket)
  .catch((err) => {
    verifyOutput.textContent = `Startup error: ${err.message}`;
  });

