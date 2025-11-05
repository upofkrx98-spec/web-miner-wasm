/**
 * server.js — WebSocket Stratum Bridge (real) with embedded stratum-client
 *
 * Single-file: contains WSS server + an embedded stratum-client implementation
 * (subscribe/authorize/notify/submit handling) based on the provided src files.
 *
 * Configure DOMAIN, PORT and certificate paths below.
 */

import https from "https";
import fs from "fs";
import net from "net";
import tls from "tls";
import crypto from "crypto";
import { WebSocketServer } from "ws";

// === CONFIG ===
const DOMAIN = "websocket-stratum.jokoooo.site";
const PORT = 443;
const BRIDGE_PATH = "/server";

// === SSL (Let's Encrypt certs) ===
const server = https.createServer({
  cert: fs.readFileSync(`/etc/letsencrypt/live/${DOMAIN}/fullchain.pem`),
  key: fs.readFileSync(`/etc/letsencrypt/live/${DOMAIN}/privkey.pem`),
});

const wss = new WebSocketServer({ noServer: true });

// === Helpers ===
const hexToBuffer = (hex) => {
  if (!hex) return Buffer.alloc(0);
  const normalized = hex.length % 2 === 0 ? hex : `0${hex}`;
  return Buffer.from(normalized, "hex");
};
const reverseBuffer = (buf) => Buffer.from(buf).reverse();
const doubleSha256 = (buf) =>
  crypto.createHash("sha256").update(crypto.createHash("sha256").update(buf).digest()).digest();

function calculateMerkleRootHex(job, extraNonce1Hex, extraNonce2Hex) {
  const coinbase = Buffer.concat([
    hexToBuffer(job.coinb1 || ""),
    hexToBuffer(extraNonce1Hex || ""),
    hexToBuffer(extraNonce2Hex || ""),
    hexToBuffer(job.coinb2 || ""),
  ]);

  let merkle = doubleSha256(coinbase);
  const branch = Array.isArray(job.merkle_branch) ? job.merkle_branch : [];

  for (const branchHex of branch) {
    const branchBuf = reverseBuffer(hexToBuffer(branchHex || ""));
    const merkleLE = reverseBuffer(merkle);
    merkle = doubleSha256(Buffer.concat([merkleLE, branchBuf]));
  }

  return merkle.toString("hex");
}

server.on("upgrade", (req, socket, head) => {
  if (req.url === BRIDGE_PATH) {
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  } else socket.destroy();
});

console.log(`[WSS] listening on wss://${DOMAIN}${BRIDGE_PATH}`);

/* ----------------------------
   Embedded "stratum-client" code
   (merged versions of methods.js, processData.js, submitWork.js, workObject.js)
   ---------------------------- */

// --- methods (templates + identifiers) ---
const authorizeMethod = "mining.authorize";
const subscribeMethod = "mining.subscribe";
const setDifficultyMethod = "mining.set_difficulty";
const notifyMethod = "mining.notify";
const submitMethod = "mining.submit";

// Templates with placeholders (we'll replace <...> before sending)
const templates = {
  subscribe: '{"id":<id>,"method":"mining.subscribe","params":[]}\n',
  authorize: '{"id":<id>,"method":"mining.authorize","params":["<worker.name>","<worker.pass>"]}\n',
  submit: '{"id":<id>,"method":"mining.submit","params":["<worker.name>","<jobID>","<ExtraNonce2>","<ntime>","<nonce>"]}\n',
  set_difficulty: '{"id":<id>,"method":"mining.extranonce.subscribe","params":[]}\n' // placeholder, not used same way
};

// --- WorkObject class (from workObject.js) ---
class WorkObject {
  constructor() {
    this.extraNonce1 = "";
    this.extraNonce2Size = 0;
    this.miningDiff = 0;
    this.jobId = 0;
    this.prevhash = "";
    this.coinb1 = "";
    this.coinb2 = "";
    this.merkle_branch = "";
    this.version = "";
    this.nbits = "";
    this.ntime = "";
    this.clean_jobs = "";
  }
}

// --- submitWork helper (will be used by factory) ---
function submitWorkString(worker, job_id, extranonce2, ntime, nonce, id) {
  // build JSON-RPC submit using template; we include id to track response
  let s =
    '{"id":' +
    id +
    ',"method":"mining.submit","params":["' +
    worker +
    '","' +
    job_id +
    '","' +
    extranonce2 +
    '","' +
    ntime +
    '","' +
    nonce +
    '"]}\n';
  return s;
}

// --- processData function (merged from processData.js) ---
// Accepts: client -> socket, updatedOptions -> callbacks/options, jsonData -> parsed JSON, workObject -> instance
function processData(client, updatedOptions, jsonData, workObject) {
  const key = jsonData.method || jsonData.id;
  const { error, result, params } = jsonData;
  const {
    onAuthorize,
    onAuthorizeSuccess,
    onAuthorizeFail,
    onSubscribe,
    onNewDifficulty,
    worker,
    password,
    onNewMiningWork,
    onSubmitWorkSuccess,
    onSubmitWorkFail,
  } = updatedOptions;

  // Helper to write authorize string when needed
  function doAuthorize(clientSocket) {
    if (worker) {
      // The processData.js original used strings with placeholders; replicate behavior:
      // We'll create an authorize call with a new id (client-side id not critical)
      const id = updatedOptions._nextId();
      const authStr = templates.authorize
        .replace("<id>", String(id))
        .replace("<worker.name>", worker)
        .replace("<worker.pass>", password || "x");
      clientSocket.write(authStr);
    }
  }

  // If jsonData.id is numeric (response), key will be that id; jsonData.method exists for notifications
  if (jsonData.method === authorizeMethod) {
    // unlikely: server not normally sends mining.authorize notifications
  }

  // handle result/error for responses by method name mapping could be complex; the original
  // processData used 'case authorizeMethod' etc. We'll roughly adapt:
  if (jsonData.method === setDifficultyMethod || (jsonData.id && jsonData.result && jsonData.result.method === setDifficultyMethod)) {
    // not typical; skip
  }

  // If it's a response object (no method), check if it's a subscribe/authorize/submit response by inspecting result
  if (!jsonData.method && jsonData.result) {
    // try to interpret as subscribe/authorize/submit results
    // subscribe response typically: [ [sub info], extranonce1, extranonce2_size ]
    if (Array.isArray(jsonData.result) && jsonData.result.length >= 2) {
      // Likely subscribe
      workObject.extraNonce1 = jsonData.result[1] || "";
      workObject.extraNonce2Size = jsonData.result[2] || 4;
      if (onSubscribe)
        onSubscribe({
          extraNonce1: workObject.extraNonce1,
          extraNonce2Size: workObject.extraNonce2Size,
        });
      // After subscribe, authorize (if worker supplied)
      doAuthorize(client);
      return;
    }
    // authorize response
    // if result is true, authorized
    if (jsonData.result === true || jsonData.result === "OK" || jsonData.result === "ok") {
      if (onAuthorizeSuccess) onAuthorizeSuccess(jsonData.error, jsonData.result);
      return;
    } else {
      if (onAuthorizeFail) onAuthorizeFail(jsonData.error, jsonData.result);
      return;
    }
  }

  // If notification "mining.set_difficulty"
  if (jsonData.method === setDifficultyMethod) {
    if (params && params.length > 0) {
      workObject.miningDiff = params[0];
      if (onNewDifficulty) onNewDifficulty(params[0]);
    }
    return;
  }

  // If notification "mining.subscribe" is not expected here as notification from server, skip

  // If notification "mining.notify" (new job)
  if (jsonData.method === notifyMethod && Array.isArray(jsonData.params)) {
    // params order for notify typically:
    // [jobId, prevhash, coinb1, coinb2, merkle_branch, version, nbits, ntime, clean_jobs]
    const p = jsonData.params;
    // Ensure indexes exist
    workObject.jobId = p[0];
    workObject.prevhash = p[1];
    workObject.coinb1 = p[2];
    workObject.coinb2 = p[3];
    workObject.merkle_branch = p[4];
    workObject.version = p[5];
    workObject.nbits = p[6];
    workObject.ntime = p[7];
    workObject.clean_jobs = p[8];
    if (onNewMiningWork) onNewMiningWork(JSON.parse(JSON.stringify(workObject)));
    return;
  }

  // If submit response (id but result is present) — handled earlier broadly
  if (!jsonData.method && (jsonData.result !== undefined || jsonData.error !== undefined)) {
    // If result truthy -> submit success
    if (jsonData.result) {
      if (onSubmitWorkSuccess) onSubmitWorkSuccess(jsonData.result);
    } else {
      if (onSubmitWorkFail) onSubmitWorkFail(jsonData.error || jsonData);
    }
    return;
  }

  // default: ignore
}

// --- Stratum Client Factory ---
// Options: { server, port, worker, password, ssl, autoReconnectOnError, callbacks... }
// callbacks: onConnect, onClose, onError, onSubscribe, onAuthorizeSuccess, onAuthorizeFail, onNewDifficulty, onNewMiningWork, onSubmitWorkSuccess, onSubmitWorkFail
function StratumClientFactory(options = {}) {
  const {
    server: poolHost,
    port: poolPort = 3333,
    ssl = false,
    autoReconnectOnError = true,
  } = options;

  // internal state
  let socket = null;
  let connected = false;
  let buffer = "";
  let reconnectTimer = null;
  let workObject = new WorkObject();
  let nextId = 1;

  // allow processData to get new request id
  options._nextId = () => nextId++;

  function emitConnect() {
    if (options.onConnect) options.onConnect();
  }
  function emitClose() {
    if (options.onClose) options.onClose();
  }
  function emitError(err) {
    if (options.onError) options.onError(err);
  }
  function emitSubscribe(payload) {
    if (options.onSubscribe) options.onSubscribe(payload);
  }
  function emitAuthorizeSuccess() {
    if (options.onAuthorizeSuccess) options.onAuthorizeSuccess();
  }
  function emitAuthorizeFail() {
    if (options.onAuthorizeFail) options.onAuthorizeFail();
  }
  function emitNewDifficulty(d) {
    if (options.onNewDifficulty) options.onNewDifficulty(d);
  }
  function emitNewMiningWork(job) {
    if (options.onNewMiningWork) options.onNewMiningWork(job);
  }
  function emitSubmitSuccess(res) {
    if (options.onSubmitWorkSuccess) options.onSubmitWorkSuccess(res);
  }
  function emitSubmitFail(err) {
    if (options.onSubmitWorkFail) options.onSubmitWorkFail(err);
  }

  function cleanupSocket() {
    try {
      if (socket) {
        socket.removeAllListeners?.();
        socket.destroy?.();
      }
    } catch (e) {}
    socket = null;
    connected = false;
    buffer = "";
  }

  function connect() {
    cleanupSocket();
    const port = Number(poolPort || 3333);
    const host = poolHost;
    const onConnectSocket = () => {
      connected = true;
      if (options.onConnect) options.onConnect();
      // when connected: send mining.subscribe
      const id = nextId++;
      const subscribeStr = templates.subscribe.replace("<id>", String(id));
      socket.write(subscribeStr);
    };

    if (ssl) {
      socket = tls.connect(port, host, {}, onConnectSocket);
    } else {
      socket = net.connect(port, host, onConnectSocket);
    }

    socket.setKeepAlive(true);

    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      // Stratum data is newline separated JSON-RPC messages
      let idx;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line) continue;
        let msgJson = null;
        try {
          msgJson = JSON.parse(line);
        } catch (err) {
          // ignore parse error but report
          emitError(new Error("Invalid JSON from pool: " + String(err)));
          continue;
        }

        // Use the processData function to interpret messages.
        try {
          processData(socket, options, msgJson, workObject);

          // Some callbacks must be invoked explicitly due to processData not calling them directly in this merged version:
          if (msgJson.method === notifyMethod && Array.isArray(msgJson.params)) {
            // job notify -> call onNewMiningWork
            emitNewMiningWork({
              job_id: msgJson.params[0],
              prevhash: msgJson.params[1],
              coinb1: msgJson.params[2],
              coinb2: msgJson.params[3],
              merkle_branch: msgJson.params[4],
              version: msgJson.params[5],
              nbits: msgJson.params[6],
              ntime: msgJson.params[7],
              clean_jobs: msgJson.params[8],
            });
          } else if (!msgJson.method && msgJson.result && Array.isArray(msgJson.result)) {
            // subscribe result -> call onSubscribe
            emitSubscribe({
              extraNonce1: msgJson.result[1] || "",
              extraNonce2Size: msgJson.result[2] || 4,
            });
          } else if (!msgJson.method && msgJson.result === true) {
            emitAuthorizeSuccess();
          } else if (!msgJson.method && (msgJson.error)) {
            // this can be submit fail or authorize fail depending on id mapping
            // we just forward to fail callback
            emitSubmitFail(msgJson.error);
          } else if (!msgJson.method && msgJson.result !== undefined) {
            // ambiguous: could be submit result -> treat as success if result truthy
            if (msgJson.result) emitSubmitSuccess(msgJson.result);
          }
        } catch (err) {
          emitError(err);
        }
      }
    });

    socket.on("close", (hadErr) => {
      connected = false;
      emitClose();
      if (autoReconnectOnError) {
        if (reconnectTimer) clearTimeout(reconnectTimer);
        reconnectTimer = setTimeout(() => connect(), 3000);
      }
    });

    socket.on("end", () => {
      connected = false;
      emitClose();
    });

    socket.on("error", (err) => {
      connected = false;
      emitError(err);
      try {
        socket.destroy();
      } catch {}
      if (autoReconnectOnError) {
        if (reconnectTimer) clearTimeout(reconnectTimer);
        reconnectTimer = setTimeout(() => connect(), 3000);
      }
    });
  }

  function submit(workerName, job_id, extranonce2, ntime, nonce) {
    if (!socket || !connected) throw new Error("stratum client not connected");
    const id = nextId++;
    const s = submitWorkString(workerName, job_id, extranonce2, ntime, nonce, id);
    socket.write(s);
  }

  function end() {
    if (reconnectTimer) clearTimeout(reconnectTimer);
    if (socket) {
      try {
        socket.end();
        socket.destroy();
      } catch {}
    }
    socket = null;
    connected = false;
  }

  return {
    connect,
    submit,
    end,
  };
}

/* ----------------------------
   WSS Bridge logic (main)
   ---------------------------- */

wss.on("connection", (ws, req) => {
  console.log(`[bridge] client connected: ${req.socket.remoteAddress}`);

  let stratum = null;
  let authorized = false;
  let workerName = "web";
  let walletAddress = "";
  let fullWorkerName = "";
  let extraNonce1Hex = "";
  let extraNonce2Size = 4;
  const jobCache = new Map();

  const send = (obj) => {
    try {
      ws.send(JSON.stringify(obj));
    } catch (e) {}
  };

  ws.on("message", async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch (e) {
      return;
    }

      // Initialize Stratum connection
      if (msg.type === "hello") {
        const { pool, wallet, worker, password } = msg;
        const [host, portStr] = (pool || "").split(":");
        const port = Number(portStr || 3333);

        workerName = worker || "web";
        walletAddress = wallet || "";
        fullWorkerName = wallet ? `${wallet}.${workerName}` : workerName;
        jobCache.clear();
        extraNonce1Hex = "";

        console.log(`[bridge] connecting to ${pool} for ${wallet}`);

        if (stratum) {
          try {
            stratum.end();
          } catch {}
          stratum = null;
        }

        // Setup options and callbacks
        const options = {
          server: host,
          port,
          worker: fullWorkerName,
          password: password || "x",
          ssl: false, // if you need TLS to pool, set true
          autoReconnectOnError: true,
          onConnect: () => {
            console.log("[stratum] connected");
            send({ type: "status", status: "stratum_connected" });
          },
          onClose: () => {
            console.log("[stratum] closed");
            jobCache.clear();
            send({ type: "status", status: "stratum_closed" });
          },
          onError: (err) => {
            console.error("[stratum] error:", err?.message || err);
            jobCache.clear();
            send({ type: "error", error: err?.message || String(err) });
          },
          onSubscribe: (payload) => {
            console.log("[stratum] subscribed", payload);
            extraNonce1Hex = payload?.extraNonce1 || "";
            extraNonce2Size = payload?.extraNonce2Size || 4;
            jobCache.clear();
            send({
              type: "status",
              status: "subscribed",
              payload: {
                extraNonce1: payload.extraNonce1 || "",
                extraNonce2Size: payload.extraNonce2Size || 4,
              },
            });
          },
          onAuthorizeSuccess: () => {
            authorized = true;
            console.log("[stratum] authorized");
            send({ type: "status", status: "authorized" });
          },
          onAuthorizeFail: () => {
            authorized = false;
            console.log("[stratum] auth failed");
            send({ type: "status", status: "auth_failed" });
          },
          onNewDifficulty: (diff) => {
            console.log("[stratum] diff", diff);
            send({ type: "diff", diff });
          },
          onNewMiningWork: (job) => {
            try {
              const jobObj = job.job_id
                ? job
                : {
                    job_id: job.job_id || job.jobId,
                    prevhash: job.prevhash,
                    coinb1: job.coinb1,
                    coinb2: job.coinb2,
                    merkle_branch: job.merkle_branch,
                    version: job.version,
                    nbits: job.nbits,
                    ntime: job.ntime,
                    clean_jobs: job.clean_jobs,
                  };

              if (!jobObj?.job_id) return;

              if (!extraNonce1Hex) {
                console.warn("[job] received before subscribe extradata ready");
                return;
              }

              if (!jobObj.prevhash || !jobObj.coinb1 || !jobObj.coinb2 || !jobObj.version || !jobObj.nbits || !jobObj.ntime) {
                console.warn("[job] missing required fields", jobObj);
                return;
              }

              if (jobObj.clean_jobs) {
                jobCache.clear();
              }

              const size = Math.max(1, Number(extraNonce2Size) || 4);
              const extranonce2 = crypto.randomBytes(size).toString("hex");
              const merkleRootHex = calculateMerkleRootHex(jobObj, extraNonce1Hex, extranonce2);

              const browserJob = {
                job_id: jobObj.job_id,
                version: jobObj.version,
                prevhash: jobObj.prevhash,
                merkle_root: merkleRootHex,
                nbits: jobObj.nbits,
                ntime: jobObj.ntime,
                extranonce2,
                extraNonce2Size: size,
                clean_jobs: jobObj.clean_jobs,
              };

              jobCache.set(browserJob.job_id, {
                extranonce2,
                ntime: browserJob.ntime,
              });

              console.log("[job] new", browserJob.job_id);
              send({ type: "job", job: browserJob });
            } catch (e) {
              console.error("[job] emit error", e);
            }
          },
          onSubmitWorkSuccess: (res) => {
            console.log("[share] accepted", res);
            send({ type: "share_result", ok: true, res });
          },
          onSubmitWorkFail: (err) => {
            console.log("[share] rejected", err);
            send({ type: "share_result", ok: false, res: err });
          },
        };

        try {
          stratum = StratumClientFactory(options);
          stratum.connect();
        } catch (err) {
          console.error("[bridge] failed to init stratum-client:", err);
          send({
            type: "error",
            error: err?.message || "Failed to init stratum-client",
          });
        }
        return;
      }

    // Browser submits share
    if (msg.type === "submit" && stratum) {
      try {
        const { job_id, extranonce2, ntime, nonce } = msg;
        const cached = jobCache.get(job_id);
        const extranonce2ToUse = cached?.extranonce2 || extranonce2;
        const ntimeToUse = cached?.ntime || ntime;
        const workerParam = fullWorkerName || workerName;

        if (!extranonce2ToUse) {
          throw new Error("missing extranonce2 for share");
        }

        // submit via stratum client
        stratum.submit(workerParam, job_id, extranonce2ToUse, ntimeToUse, nonce);
        send({ type: "submitted", job_id, nonce });
        console.log("[submit]", job_id, nonce);
      } catch (e) {
        send({ type: "error", error: e?.message || String(e) });
      }
      return;
    }

    // Stop connection
    if (msg.type === "stop") {
      if (stratum) stratum.end();
      stratum = null;
      send({ type: "status", status: "stopped" });
      console.log("[bridge] stopped by client");
    }
  });

  ws.on("close", () => {
    console.log("[bridge] client disconnected");
    if (stratum) stratum.end();
    jobCache.clear();
  });
});

server.listen(PORT, () => {
  console.log(`[bridge] running securely on wss://${DOMAIN}${BRIDGE_PATH}`);
});