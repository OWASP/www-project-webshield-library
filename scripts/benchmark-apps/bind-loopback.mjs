// Preload for benchmark child processes: force listeners that omit an explicit
// host (or use a wildcard address) onto IPv4 loopback. The pinned applications
// are deliberately vulnerable and must only be reachable from this machine.
import net from "node:net";

const LOOPBACK = "127.0.0.1";
const WILDCARD_HOSTS = new Set([undefined, null, "", "0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0"]);
const originalListen = net.Server.prototype.listen;

const isWildcard = (host) => host === undefined || host === null || WILDCARD_HOSTS.has(String(host));
const isPort = (value) => typeof value === "number" || (typeof value === "string" && /^\d+$/.test(value));

net.Server.prototype.listen = function (...args) {
  if (args.length === 0) return originalListen.apply(this, args);
  const first = args[0];

  if (typeof first === "object" && first !== null && !Array.isArray(first)) {
    if (first.port !== undefined && isWildcard(first.host)) {
      return originalListen.call(this, { ...first, host: LOOPBACK }, ...args.slice(1));
    }
    return originalListen.apply(this, args);
  }

  if (isPort(first)) {
    if (args.length === 1) {
      return originalListen.call(this, first, LOOPBACK);
    }
    const second = args[1];
    if (typeof second === "string") {
      if (isWildcard(second)) return originalListen.call(this, first, LOOPBACK, ...args.slice(2));
      return originalListen.apply(this, args);
    }
    return originalListen.call(this, first, LOOPBACK, ...args.slice(1));
  }

  return originalListen.apply(this, args);
};
