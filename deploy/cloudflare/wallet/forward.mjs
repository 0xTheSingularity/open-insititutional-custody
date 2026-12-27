/**
 * Runs in the container: gives each chain a loopback port that leads to the
 * front door (gate.js). The front door recognises a chain by the Host header,
 * so a plain TCP forwarder is not enough.
 *   node forward.mjs 9901 singularity.gate [sepolia.gate ...]   ports count up
 */
import http from "node:http";

export const forward = (host, port = 80) => http.createServer((request, reply) => {
  const out = http.request({ host, port, method: request.method, path: request.url, headers: { ...request.headers, host } }, (answer) => {
    reply.writeHead(answer.statusCode, answer.headers);
    answer.pipe(reply);
  });
  // Cut short, never half a reply that looks whole.
  out.on("error", (error) => { console.error(`forward: ${host}: ${error.message}`); reply.destroy(); });
  request.pipe(out);
});

if (process.argv[1] === import.meta.filename) {
  const [first, ...hosts] = process.argv.slice(2);
  hosts.forEach((host, i) => forward(host).listen(Number(first) + i, "127.0.0.1"));
}
