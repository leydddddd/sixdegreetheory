/*
 * trace_runtime.js — Reference Read-Only Frida Collector for SixDegrees (Stage 5.2c)
 * ==================================================================================
 * Strictly read-only instrumentation scoped to a single target module (`TARGET_MODULE`).
 * Never modifies target memory, registers, arguments, or return values.
 *
 * Captures:
 *   - `runtime_edges`:   observed module-local call/indirect-call transitions (`from_rva -> to_rva`)
 *   - `runtime_apis`:    observed OS-boundary API calls mapped back to caller RVA
 *   - `runtime_strings`: optional observed string literals at configured hook RVAs
 *   - `visited_rvas`:    executed RVAs inside TARGET_MODULE for differential coverage (`exportCoverage`)
 *
 * Example usage (Frida Python / CLI):
 *   script.exports_sync.set_target_module("GameAssembly.dll")
 *   script.exports_sync.attach_api_hooks(["WSASend", "CreateFileW", "CryptEncrypt"])
 *   script.exports_sync.start_stalker(thread_id)
 *   ... trigger target action ...
 *   const trace = script.exports_sync.dump_trace()
 *   const cov = script.exports_sync.export_coverage()
 */

"use strict";

const CONFIG = {
  targetModule: "GameAssembly.dll",
  maxEdges: 25000,
  maxApis: 10000,
  maxStrings: 4000,
  defaultApis: [
    "WSASend",
    "WSARecv",
    "send",
    "recv",
    "CreateFileW",
    "WriteFile",
    "ReadFile",
    "CryptEncrypt",
    "CryptDecrypt",
    "BCryptEncrypt",
  ],
};

let targetMod = null;
let modBase = ptr(0);
let modEnd = ptr(0);

const edgeMap = Object.create(null);    // "from_rva->to_rva" -> { from_rva, to_rva, count }
const apiMap = Object.create(null);     // "caller_rva|api" -> { caller_rva, api, count }
const stringMap = Object.create(null);  // "caller_rva|value" -> { caller_rva, value }
const visitedRvas = new Set();
const attachedListeners = [];

function resolveTargetModule(name) {
  const modName = name || CONFIG.targetModule;
  const mod = Process.findModuleByName(modName);
  if (!mod) {
    throw new Error(`Target module not loaded: ${modName}`);
  }
  CONFIG.targetModule = mod.name;
  targetMod = mod;
  modBase = mod.base;
  modEnd = mod.base.add(mod.size);
  return mod;
}

function ensureModule() {
  if (!targetMod) {
    resolveTargetModule(CONFIG.targetModule);
  }
  return targetMod;
}

function toRva(address) {
  if (!targetMod || !address) return null;
  const p = ptr(address);
  if (p.compare(modBase) < 0 || p.compare(modEnd) >= 0) {
    return null;
  }
  return "0x" + p.sub(modBase).toString(16).toUpperCase();
}

function recordEdge(fromAddr, toAddr) {
  const fromRva = toRva(fromAddr);
  const toRvaStr = toRva(toAddr);
  if (!fromRva || !toRvaStr) return;

  visitedRvas.add(fromRva);
  visitedRvas.add(toRvaStr);

  const key = `${fromRva}->${toRvaStr}`;
  const existing = edgeMap[key];
  if (existing) {
    existing.count += 1;
    return;
  }
  if (Object.keys(edgeMap).length >= CONFIG.maxEdges) return;
  edgeMap[key] = { from_rva: fromRva, to_rva: toRvaStr, count: 1 };
}

function recordApiHit(callerAddr, apiName) {
  const callerRva = toRva(callerAddr);
  if (!callerRva || !apiName) return;

  visitedRvas.add(callerRva);
  const key = `${callerRva}|${apiName}`;
  const existing = apiMap[key];
  if (existing) {
    existing.count += 1;
    return;
  }
  if (Object.keys(apiMap).length >= CONFIG.maxApis) return;
  apiMap[key] = { caller_rva: callerRva, api: String(apiName), count: 1 };
}

function recordStringHit(callerAddr, value) {
  const callerRva = toRva(callerAddr);
  if (!callerRva || typeof value !== "string") return;
  const cleaned = value.trim();
  if (cleaned.length < 2) return;
  const truncated = cleaned.slice(0, 160);
  const key = `${callerRva}|${truncated}`;
  if (stringMap[key]) return;
  if (Object.keys(stringMap).length >= CONFIG.maxStrings) return;
  stringMap[key] = { caller_rva: callerRva, value: truncated };
}

function startStalker(threadId) {
  ensureModule();
  const tid = threadId || Process.getCurrentThreadId();
  Stalker.follow(tid, {
    events: {
      call: true,
      ret: false,
      exec: false,
      block: false,
      compile: true,
    },
    onReceive(events) {
      const parsed = Stalker.parse(events, { annotate: false, stringify: false });
      for (let i = 0; i < parsed.length; i++) {
        const ev = parsed[i];
        const kind = ev[0];
        if (kind === "call") {
          recordEdge(ev[1], ev[2]);
        } else if (kind === "compile") {
          const rva = toRva(ev[1]);
          if (rva) visitedRvas.add(rva);
        }
      }
    },
  });
  return { ok: true, thread_id: tid, module: targetMod.name, image_base: modBase.toString() };
}

function stopStalker(threadId) {
  const tid = threadId || Process.getCurrentThreadId();
  Stalker.unfollow(tid);
  Stalker.flush();
  return { ok: true, thread_id: tid };
}

function attachApiHooks(apiNames) {
  ensureModule();
  const names = Array.isArray(apiNames) && apiNames.length ? apiNames : CONFIG.defaultApis;
  const hooked = [];
  for (let i = 0; i < names.length; i++) {
    const api = String(names[i]);
    const addr = Module.findExportByName(null, api);
    if (!addr) continue;
    const listener = Interceptor.attach(addr, {
      onEnter() {
        recordApiHit(this.returnAddress, api);
      },
    });
    attachedListeners.push(listener);
    hooked.push(api);
  }
  return hooked;
}

function attachStringHook(rvaHex, argIndex, isUtf16) {
  ensureModule();
  const offset = ptr(rvaHex);
  const hookAddr = modBase.add(offset);
  const idx = Number(argIndex || 0);
  const utf16 = Boolean(isUtf16);
  const listener = Interceptor.attach(hookAddr, {
    onEnter(args) {
      try {
        const strPtr = args[idx];
        if (!strPtr || strPtr.isNull()) return;
        const text = utf16 ? strPtr.readUtf16String(160) : strPtr.readUtf8String(160);
        if (text) recordStringHit(this.returnAddress, text);
      } catch (_err) {
        // Read-only best-effort capture; ignore invalid pointers.
      }
    },
  });
  attachedListeners.push(listener);
  return { ok: true, address: hookAddr.toString(), rva: "0x" + offset.toString(16).toUpperCase() };
}

function dumpTrace() {
  ensureModule();
  return {
    schema: "six-degrees-runtime/v1",
    module: targetMod.name,
    image_base: modBase.toString(),
    runtime_edges: Object.values(edgeMap),
    runtime_apis: Object.values(apiMap),
    runtime_strings: Object.values(stringMap),
  };
}

function exportCoverage() {
  ensureModule();
  return {
    module: targetMod.name,
    image_base: modBase.toString(),
    rvas: Array.from(visitedRvas).sort(),
  };
}

function resetTrace() {
  for (const k of Object.keys(edgeMap)) delete edgeMap[k];
  for (const k of Object.keys(apiMap)) delete apiMap[k];
  for (const k of Object.keys(stringMap)) delete stringMap[k];
  visitedRvas.clear();
  return { ok: true };
}

rpc.exports = {
  setTargetModule: resolveTargetModule,
  startStalker,
  stopStalker,
  attachApiHooks,
  attachStringHook,
  dumpTrace,
  exportCoverage,
  resetTrace,
};
