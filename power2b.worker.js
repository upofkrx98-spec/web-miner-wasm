// power2b.worker.js — Power2B WASM real miner
let wasm = null;
let hashFunc = null;
let running = false;
let threadId = 0;
let totalThreads = 1;
let currentJob = null;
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

const hexToBytes = (hex) => new Uint8Array(hex.match(/.{2}/g).map((x) => parseInt(x, 16)));
const reverse = (b) => Uint8Array.from(b).reverse();

function bitsToTarget(bits) {
  const n = parseInt(bits, 16);
  const exp = n >>> 24;
  const mant = n & 0xffffff;
  const target = new Uint8Array(32);
  let i = 32 - exp;
  if (i < 0) i = 0;
  target[i] = (mant >>> 16) & 0xff;
  target[i + 1] = (mant >>> 8) & 0xff;
  target[i + 2] = mant & 0xff;
  return target;
}

function meetsTarget(hashLE, targetBE) {
  const hBE = reverse(hashLE);
  for (let i = 0; i < 32; i++) {
    if (hBE[i] < targetBE[i]) return true;
    if (hBE[i] > targetBE[i]) return false;
  }
  return true;
}

function buildHeader(job, nonce) {
  const out = new Uint8Array(80);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, parseInt(job.version, 16), true);
  out.set(hexToBytes(job.prevhash).reverse(), 4);
  out.set(hexToBytes(job.merkle_root || job.merkle_branch[0] || "00".repeat(32)).reverse(), 36);
  dv.setUint32(68, parseInt(job.ntime, 16), true);
  dv.setUint32(72, parseInt(job.nbits, 16), true);
  dv.setUint32(76, nonce >>> 0, true);
  return out;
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

async function mine() {
  const target = bitsToTarget(currentJob.nbits);
  let nonce = (Math.random() * 0xffffffff) >>> 0;
  while (running) {
    const header = buildHeader(currentJob, nonce);
    const hash = hashHeader(header);
    hashes++;
    if (meetsTarget(hash, target)) {
      post("share", {
        job_id: currentJob.job_id,
        extranonce2: (Math.random() * 0xffffffff >>> 0).toString(16).padStart(8, "0"),
        ntime: currentJob.ntime,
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
    currentJob = m.job;
    running = true;
    await loadWasm();
    mine();
  } else if (m.type === "job") {
    currentJob = m.job;
  } else if (m.type === "stop") {
    running = false;
    close();
  }
};