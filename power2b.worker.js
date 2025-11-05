// power2b.worker.js — Power2B WASM real miner
let wasm = null;
let hashFunc = null;
let running = false;
let threadId = 0;
let totalThreads = 1;
let jobState = null;
let hashes = 0;
let lastRate = performance.now();

function post(type, data = {}) {
  postMessage({ type, ...data });
}

async function loadWasm() {
  if (wasm) return wasm;
  importScripts("./power2b.js");
  wasm = await createModule();
  hashFunc = wasm.cwrap("power2b_hash_c", "number", ["number", "number", "number"]);
  post("ready");
  return wasm;
}

const hexToBytes = (hex) => {
  if (!hex || typeof hex !== "string") return new Uint8Array();
  const normalized = hex.length % 2 === 0 ? hex : `0${hex}`;
  const pairs = normalized.match(/.{1,2}/g) || [];
  return new Uint8Array(pairs.map((x) => parseInt(x, 16)));
};
const reverse = (b) => Uint8Array.from(b).reverse();
const parseHexUint32 = (value) => (Number.parseInt(value || "0", 16) >>> 0);

function bitsToTarget(bits) {
  const normalized = (bits || "ffffffff").padStart(8, "0");
  const value = BigInt(`0x${normalized}`);
  const exp = Number((value >> 24n) & 0xffn);
  const mant = Number(value & 0xffffffn);
  const shift = Math.max(exp - 3, 0);
  let targetBig = BigInt(mant) * (1n << (BigInt(8 * shift)));
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(targetBig & 0xffn);
    targetBig >>= 8n;
  }
  return out;
}

function meetsTarget(hashLE, targetBE) {
  const hBE = reverse(hashLE);
  for (let i = 0; i < 32; i++) {
    if (hBE[i] < targetBE[i]) return true;
    if (hBE[i] > targetBE[i]) return false;
  }
  return true;
}

function hashHeader(bytes) {
  const inPtr = wasm._malloc(80);
  const outPtr = wasm._malloc(32);
  wasm.HEAPU8.set(bytes, inPtr);
  hashFunc(inPtr, 80, outPtr);
  const out = wasm.HEAPU8.slice(outPtr, outPtr + 32);
  wasm._free(inPtr);
  wasm._free(outPtr);
  return out;
}

function prepareJob(rawJob) {
  if (!rawJob?.merkle_root || !rawJob?.extranonce2) {
    throw new Error("job missing merkle_root or extranonce2");
  }

  const headerTemplate = new Uint8Array(80);
  const view = new DataView(headerTemplate.buffer);
  view.setUint32(0, parseHexUint32(rawJob.version), true);
  headerTemplate.set(hexToBytes(rawJob.prevhash).reverse(), 4);
  headerTemplate.set(hexToBytes(rawJob.merkle_root).reverse(), 36);
  view.setUint32(68, parseHexUint32(rawJob.ntime), true);
  view.setUint32(72, parseHexUint32(rawJob.nbits), true);
  view.setUint32(76, 0, true);

  return {
    ...rawJob,
    headerTemplate,
    target: bitsToTarget(rawJob.nbits),
  };
}

async function mine() {
  if (!jobState) return;

  const header = jobState.headerTemplate.slice();
  const view = new DataView(header.buffer);
  const target = jobState.target;
  let nonce = ((Math.random() * 0xffffffff) >>> 0) + threadId;
  hashes = 0;
  lastRate = performance.now();

  while (running && jobState) {
    view.setUint32(76, nonce >>> 0, true);
    const hash = hashHeader(header);
    hashes++;
    if (meetsTarget(hash, target)) {
      post("share", {
        job_id: jobState.job_id,
        extranonce2: jobState.extranonce2,
        ntime: jobState.ntime,
        nonce: nonce.toString(16).padStart(8, "0"),
      });
    }
    const now = performance.now();
    if (now - lastRate > 1000) {
      const hps = hashes / ((now - lastRate) / 1000);
      post("hashrate", { id: threadId, hps });
      hashes = 0;
      lastRate = now;
    }
    nonce = (nonce + totalThreads) >>> 0;
    if ((nonce & 0x3fff) === 0) await new Promise((r) => setTimeout(r, 0));
  }
}

onmessage = async (e) => {
  const m = e.data || {};
  if (m.type === "start") {
    threadId = m.id || 0;
    totalThreads = m.total || 1;
    running = true;
    await loadWasm();
    try {
      jobState = prepareJob(m.job);
    } catch (err) {
      post("error", { error: err?.message || String(err) });
      running = false;
      return;
    }
    mine();
  } else if (m.type === "job") {
    try {
      jobState = prepareJob(m.job);
    } catch (err) {
      post("error", { error: err?.message || String(err) });
      running = false;
    }
  } else if (m.type === "stop") {
    running = false;
    jobState = null;
    close();
  }
};