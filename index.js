// index.js — Power2B Web Miner (real pool via wss://websocket-stratum.jokoooo.site/server)

const WSS_URL = "wss://websocket-stratum.jokoooo.site/server";
let ws = null;
let workers = [];
let accepted = 0, rejected = 0;
let currentJob = null;
const bridgeState = {
  extraNonce1: "",
  extraNonce2Size: 4,
};

const ui = {
  pool: document.getElementById("pool"),
  wallet: document.getElementById("wallet"),
  threads: document.getElementById("threads"),
  status: document.getElementById("status"),
  rate: document.getElementById("rate"),
  acc: document.getElementById("acc"),
  rej: document.getElementById("rej"),
  log: document.getElementById("log"),
};

function log(...a) {
  ui.log.textContent += a.join(" ") + "\n";
  ui.log.scrollTop = ui.log.scrollHeight;
}

function setStatus(text, ok = true) {
  ui.status.textContent = `Status: ${text}`;
  ui.status.style.background = ok ? "#0a4" : "#a40";
}

function spawnWorkers(job, threads) {
  killWorkers();
  for (let i = 0; i < threads; i++) {
    const w = new Worker("./power2b.worker.js");
    w.onmessage = (e) => {
      const m = e.data || {};
      if (m.type === "hashrate") {
        ui.rate.textContent = `Hashrate: ${(m.hps / 1000).toFixed(2)} KH/s`;
      } else if (m.type === "share") {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({
            type: "submit",
            job_id: m.job_id,
            extranonce2: m.extranonce2,
            ntime: m.ntime,
            nonce: m.nonce,
          }));
          log("[submit]", m.job_id, m.nonce);
        }
      } else if (m.type === "error") {
        log("[worker error]", m.error);
      }
    };
    w.postMessage({ type: "start", id: i, total: threads, job });
    workers.push(w);
  }
  setStatus("mining", true);
  log(`[workers] started ${threads} threads`);
}

function killWorkers() {
  for (const w of workers) {
    try { w.terminate(); } catch {}
  }
  workers = [];
}

async function connectBridge(pool, wallet) {
  ws = new WebSocket(WSS_URL);
  bridgeState.extraNonce1 = "";
  bridgeState.extraNonce2Size = 4;
  ws.onopen = () => {
    setStatus("connected", true);
    log("[ws] connected:", WSS_URL);
    ws.send(JSON.stringify({
      type: "hello",
      pool,
      wallet,
      worker: "web",
      password: "x",
    }));
  };

    ws.onmessage = (e) => {
      const msg = JSON.parse(e.data);

      if (msg.type === "status") {
        log("[status]", msg.status);
        if (msg.payload) {
          if (msg.payload.extraNonce1) bridgeState.extraNonce1 = msg.payload.extraNonce1;
          if (msg.payload.extraNonce2Size) bridgeState.extraNonce2Size = msg.payload.extraNonce2Size;
        }
        if (msg.status === "authorized") setStatus("authorized", true);
      }

      if (msg.type === "diff") {
        log("[diff]", msg.diff);
      }

      if (msg.type === "job") {
        currentJob = {
          ...msg.job,
          extraNonce1: bridgeState.extraNonce1,
          extraNonce2Size: bridgeState.extraNonce2Size,
        };

        if (!currentJob.merkle_root || !currentJob.extranonce2) {
          log("[job] missing merkle_root/extranonce2", JSON.stringify(currentJob));
          return;
        }

        log("[new job]", currentJob.job_id);
        const threads = Math.max(1, Number(ui.threads.value) || 1);
        spawnWorkers(currentJob, threads);
      }

      if (msg.type === "share_result") {
        if (msg.ok) {
          accepted++;
          ui.acc.textContent = `Accepted: ${accepted}`;
          log("[accepted]");
        } else {
          rejected++;
          ui.rej.textContent = `Rejected: ${rejected}`;
          log("[rejected]", msg.res || "");
        }
      }

      if (msg.type === "error") {
        setStatus("error", false);
        log("[error]", msg.error);
      }
    };

  ws.onclose = () => {
    setStatus("closed", false);
    log("[ws] closed");
    killWorkers();
  };
}

window.startMiner = async () => {
  const pool = ui.pool.value.trim();
  const wallet = ui.wallet.value.trim();
  if (!pool || !wallet) {
    log("[start] pool/wallet required");
    return;
  }
  setStatus("connecting", true);
  connectBridge(pool, wallet);
};

window.stopMiner = () => {
  if (ws) ws.close();
  killWorkers();
  setStatus("stopped", false);
  log("[stopped]");
};

setStatus("idle", true);
log("[ready] Power2B miner ready");